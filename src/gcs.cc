#include <atomic>
#include <chrono>
#include <filesystem>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "helpers.hh"
#include "nix/store/filetransfer.hh"
#include "nix/store/http-binary-cache-store.hh"
#include "nix/store/store-registration.hh"
#include "nix/util/callback.hh"
#include "nix/util/config-global.hh"
#include "nix/util/environment-variables.hh"
#include "nix/util/error.hh"
#include "nix/util/file-system.hh"
#include "nix/util/ref.hh"
#include "nix/util/serialise.hh"
#include "nix/util/sync.hh"
#include "nix/util/url.hh"

namespace nix_plugin_gcs {

using namespace nix;

struct GcsSettings : Config
{
    Setting<std::optional<AbsolutePath>> credentialsFile{
        this,
        std::nullopt,
        "gcs-credentials-file",
        R"(
          Absolute path to a Google Cloud Workload Identity Federation
          (`external_account`) credential configuration file. Takes precedence
          over `GOOGLE_APPLICATION_CREDENTIALS`; when neither is set, tokens
          are fetched from the GCE metadata server.
        )"};
};

static GcsSettings gcsSettings;
static GlobalConfig::Register rGcsSettings(&gcsSettings);

static std::optional<std::filesystem::path>
toStdPath(const std::optional<AbsolutePath> & p)
{
    if (!p)
        return std::nullopt;
    return p->path();
}

struct TokenProvider
{
    // Separate FileTransfer so a 401 retry running on the shared transfer's
    // worker thread can fetch a fresh token without deadlocking.
    ref<FileTransfer> transfer = makeFileTransfer();

    // Keyed by credential file path (empty string for the GCE metadata server)
    // so multiple stores using different credentials do not mix tokens.
    Sync<std::map<std::string, Token>> cached;

    FileTransferResult fetchChecked(FileTransferRequest & request, std::string_view trace) const
    {
        try {
            return transfer->download(request);
        } catch (FileTransferError & e) {
            // Remap to Misc so HttpBinaryCacheStore surfaces auth failures as
            // errors instead of treating 404/403 from token endpoints as cache misses.
            e.error = FileTransfer::Misc;
            e.addTrace({}, "%s", trace);
            throw;
        }
    }

    Token fetchFromMetadata(std::chrono::steady_clock::time_point now) const
    {
        FileTransferRequest request{VerbatimURL{std::string{metadataTokenUrl}}};
        request.headers.emplace_back("Metadata-Flavor", "Google");
        auto response = fetchChecked(request, "while fetching access token from GCE metadata server");
        return parseMetadataTokenResponse(response.data, now);
    }

    Token
    fetchFromExternalAccount(const std::filesystem::path & credPath, std::chrono::steady_clock::time_point now) const
    {
        auto cfg = parseExternalAccountConfig(readFile(credPath), credPath);

        std::string rawSubject;
        if (cfg.sourceFile) {
            rawSubject = readFile(*cfg.sourceFile);
        } else {
            FileTransferRequest request{VerbatimURL{*cfg.sourceUrl}};
            for (const auto & [name, value] : cfg.sourceHeaders)
                request.headers.emplace_back(name, value);
            rawSubject = fetchChecked(request, fmt("while fetching WIF subject token from '%s'", *cfg.sourceUrl)).data;
        }
        auto subjectToken = extractSubjectToken(rawSubject, cfg, credPath);

        auto stsBody = formEncode({
            {"grant_type", stsGrantType},
            {"audience", cfg.audience},
            {"scope", cloudPlatformScope},
            {"requested_token_type", stsRequestedTokenType},
            {"subject_token", subjectToken},
            {"subject_token_type", cfg.subjectTokenType},
        });
        StringSource stsSource{stsBody};
        FileTransferRequest stsRequest{VerbatimURL{cfg.tokenUrl}};
        stsRequest.method = HttpMethod::Post;
        stsRequest.mimeType = "application/x-www-form-urlencoded";
        stsRequest.data = FileTransferRequest::UploadData{stsSource};

        auto stsResponse = fetchChecked(stsRequest, fmt("while exchanging WIF subject token at '%s'", cfg.tokenUrl));
        auto stsToken = parseStsTokenResponse(stsResponse.data, cfg.tokenUrl, cfg.impersonationUrl.empty(), now);
        if (cfg.impersonationUrl.empty())
            return stsToken;

        auto impBody = buildImpersonationRequestBody(cfg);
        StringSource impSource{impBody};
        FileTransferRequest impRequest{VerbatimURL{cfg.impersonationUrl}};
        impRequest.method = HttpMethod::Post;
        impRequest.mimeType = "application/json";
        impRequest.headers.emplace_back("Authorization", "Bearer " + stsToken.value);
        impRequest.data = FileTransferRequest::UploadData{impSource};

        auto impResponse =
            fetchChecked(impRequest, fmt("while impersonating service account at '%s'", cfg.impersonationUrl));
        return parseImpersonationResponse(impResponse.data, cfg.impersonationUrl, now, std::chrono::system_clock::now());
    }

    std::string get(const std::optional<std::filesystem::path> & credPath)
    {
        auto key = credPath ? credPath->string() : std::string{};
        auto state(cached.lock());
        auto now = std::chrono::steady_clock::now();
        if (auto it = state->find(key); it != state->end() && it->second.expiresAt - now >= refreshWindow)
            return it->second.value;

        Token token = credPath ? fetchFromExternalAccount(*credPath, now) : fetchFromMetadata(now);
        (*state)[key] = token;
        return token.value;
    }

    void invalidate(const std::optional<std::filesystem::path> & credPath, const std::string & value)
    {
        auto key = credPath ? credPath->string() : std::string{};
        auto state(cached.lock());
        if (auto it = state->find(key); it != state->end() && it->second.value == value)
            state->erase(it);
    }
};

// Intentionally leaked, matching Nix's shared FileTransfer, so stores
// outliving static destructors remain valid during shutdown.
static ref<TokenProvider> tokenProvider()
{
    static auto * const instance = new ref<TokenProvider>(make_ref<TokenProvider>());
    return *instance;
}

struct AuthorizedFileTransfer : FileTransfer
{
    ref<FileTransfer> inner;
    ref<TokenProvider> tokens;
    std::optional<std::filesystem::path> storeCredentialsFile;

    AuthorizedFileTransfer(
        ref<FileTransfer> inner,
        ref<TokenProvider> tokens,
        std::optional<std::filesystem::path> storeCredentialsFile)
        : inner(std::move(inner))
        , tokens(std::move(tokens))
        , storeCredentialsFile(std::move(storeCredentialsFile))
    {
    }

    // Indirection so unpauseTransfer still reaches the active inner transfer
    // after a 401 retry replaces it.
    struct PendingTransfer : Item
    {
        Sync<std::optional<ItemHandle>> innerHandle;
    };

    using SharedCallback = std::shared_ptr<Callback<FileTransferResult>>;

    ItemHandle
    enqueueFileTransfer(const FileTransferRequest & request, Callback<FileTransferResult> callback) override
    {
        auto pending = std::make_shared<PendingTransfer>();
        auto sharedCallback = std::make_shared<Callback<FileTransferResult>>(std::move(callback));

        if (isStorageUrl(request.uri)) {
            auto credPath = resolveCredentialsFile(
                storeCredentialsFile, toStdPath(gcsSettings.credentialsFile.get()), getEnv("GOOGLE_APPLICATION_CREDENTIALS"));
            send(inner, tokens, credPath, pending, request, sharedCallback, /* allowRetry = */ true);
        } else {
            auto handle(pending->innerHandle.lock());
            *handle = inner->enqueueFileTransfer(request, {[pending, sharedCallback](std::future<FileTransferResult> result) {
                try {
                    (*sharedCallback)(result.get());
                } catch (...) {
                    sharedCallback->rethrow();
                }
            }});
        }

        return ItemHandle(std::weak_ptr<Item>(pending));
    }

    // Static because the completion callback may run after this decorator and
    // its store have been destroyed.
    static void send(
        const ref<FileTransfer> & inner,
        const ref<TokenProvider> & tokens,
        const std::optional<std::filesystem::path> & credPath,
        const std::shared_ptr<PendingTransfer> & pending,
        const FileTransferRequest & request,
        const SharedCallback & callback,
        bool allowRetry)
    {
        auto token = tokens->get(credPath);

        auto authorized = request;
        authorized.headers.emplace_back("Authorization", "Bearer " + token);

        std::shared_ptr<std::atomic<bool>> dataSent;
        if (allowRetry && request.dataCallback) {
            dataSent = std::make_shared<std::atomic<bool>>(false);
            authorized.dataCallback = [dataSent, forward = request.dataCallback](std::string_view data) {
                auto pause = forward(data);
                if (pause == PauseTransfer::No)
                    dataSent->store(true);
                return pause;
            };
        }

        // Hold the lock until innerHandle is stored so an immediate 401 retry
        // cannot overwrite it in reverse order.
        auto handle(pending->innerHandle.lock());
        *handle = inner->enqueueFileTransfer(
            authorized,
            {[inner, tokens, credPath, pending, request, callback, allowRetry, token, dataSent](
                 std::future<FileTransferResult> result) {
                try {
                    (*callback)(result.get());
                } catch (FileTransferError & e) {
                    if (e.error != FileTransfer::Unauthorized) {
                        callback->rethrow();
                        return;
                    }
                    tokens->invalidate(credPath, token);
                    // Cannot retry once bytes have been handed to dataCallback.
                    if (!allowRetry || (dataSent && dataSent->load())) {
                        callback->rethrow();
                        return;
                    }
                    try {
                        send(inner, tokens, credPath, pending, request, callback, /* allowRetry = */ false);
                    } catch (...) {
                        callback->rethrow();
                    }
                } catch (...) {
                    callback->rethrow();
                }
            }});
    }

    void unpauseTransfer(ItemHandle handle) override
    {
        auto item = handle.item.lock();
        if (!item)
            return;
        auto innerHandle = *std::static_pointer_cast<PendingTransfer>(item)->innerHandle.lock();
        if (innerHandle)
            inner->unpauseTransfer(*innerHandle);
    }
};

struct GcsBinaryCacheStoreConfig : HttpBinaryCacheStoreConfig
{
    ParsedURL originalUrl;

    Setting<std::optional<AbsolutePath>> credentialsFile{
        this,
        std::nullopt,
        "credentials-file",
        R"(
          Absolute path to a Google Cloud Workload Identity Federation
          (`external_account`) credential configuration file for this store.
          Overrides `gcs-credentials-file` and `GOOGLE_APPLICATION_CREDENTIALS`.
        )"};

    GcsBinaryCacheStoreConfig(const Params & params)
        : StoreConfig(params, FilePathType::Unix)
        , HttpBinaryCacheStoreConfig(params)
    {
    }

    GcsBinaryCacheStoreConfig(ParsedURL url, const Params & params)
        : StoreConfig(params, FilePathType::Unix)
        , HttpBinaryCacheStoreConfig(toHttpsUrl(url), params)
        , originalUrl(std::move(url))
    {
        while (!originalUrl.path.empty() && originalUrl.path.back().empty())
            originalUrl.path.pop_back();
    }

    static std::string name()
    {
        return "Google Cloud Storage Binary Cache Store";
    }

    static StringSet uriSchemes()
    {
        return {"gs"};
    }

    static std::string doc()
    {
        return R"(
**Store URL format**: `gs://`*bucket*, `gs://`*bucket*`/`*prefix*

A binary cache stored in a Google Cloud Storage bucket. Maps to the HTTP
binary cache store at `https://storage.googleapis.com/`*bucket*`/`*prefix* and
authenticates requests using Workload Identity Federation (`?credentials-file=`,
`gcs-credentials-file`, or `GOOGLE_APPLICATION_CREDENTIALS`) or the Compute
Engine instance's service account token from the metadata server.
)";
    }

    StoreReference getReference() const override
    {
        return {
            .variant =
                StoreReference::Specified{
                    .scheme = "gs",
                    .authority = originalUrl.renderAuthorityAndPath(),
                },
            .params = getQueryParams(),
        };
    }

    ref<Store> openStore() const override
    {
        return HttpBinaryCacheStoreConfig::openStore(
            make_ref<AuthorizedFileTransfer>(getFileTransfer(), tokenProvider(), toStdPath(credentialsFile.get())));
    }
};

static RegisterStoreImplementation<GcsBinaryCacheStoreConfig> registered;

} // namespace nix_plugin_gcs
