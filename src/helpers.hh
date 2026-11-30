#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "nix/util/error.hh"
#include "nix/util/url.hh"
#include "nix/util/util.hh"

namespace nix_plugin_gcs {

using namespace nix;

inline constexpr std::string_view storageHost = "storage.googleapis.com";

inline constexpr std::string_view metadataTokenUrl =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";

inline constexpr std::string_view cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform";
inline constexpr std::string_view stsGrantType = "urn:ietf:params:oauth:grant-type:token-exchange";
inline constexpr std::string_view stsRequestedTokenType = "urn:ietf:params:oauth:token-type:access_token";

// GCE metadata caches tokens until 5 minutes before expiry; refresh on the same window.
inline constexpr std::chrono::seconds refreshWindow{300};
inline constexpr int64_t maxTokenLifetimeSeconds = int64_t{365} * 24 * 60 * 60;

struct Token
{
    std::string value;
    std::chrono::steady_clock::time_point expiresAt;
};

struct ExternalAccountConfig
{
    std::string audience;
    std::string subjectTokenType;
    std::string tokenUrl;
    std::string impersonationUrl;
    std::optional<int64_t> tokenLifetimeSeconds;

    std::optional<std::string> sourceFile;
    std::optional<std::string> sourceUrl;
    std::vector<std::pair<std::string, std::string>> sourceHeaders;

    bool jsonFormat = false;
    std::string subjectTokenFieldName;
};

/**
 * Resolves the WIF credential file path by precedence: per-store
 * `?credentials-file=`, then `nix.conf` `gcs-credentials-file`, then
 * `GOOGLE_APPLICATION_CREDENTIALS`. Returns `std::nullopt` to use the GCE
 * metadata server.
 */
inline std::optional<std::filesystem::path> resolveCredentialsFile(
    const std::optional<std::filesystem::path> & storeParam,
    const std::optional<std::filesystem::path> & globalSetting,
    const std::optional<std::string> & envVar)
{
    if (storeParam && !storeParam->empty())
        return storeParam;
    if (globalSetting && !globalSetting->empty())
        return globalSetting;
    if (envVar && !envVar->empty())
        return std::filesystem::path{*envVar};
    return std::nullopt;
}

inline const ParsedURL & storageOrigin()
{
    static const ParsedURL origin = parseURL(concatStrings("https://", storageHost));
    return origin;
}

/**
 * Returns true only for HTTPS URLs targeting `storage.googleapis.com`.
 * Used to avoid sending bearer tokens to arbitrary hosts or plain HTTP URLs
 * referenced by `.narinfo` `URL:` fields.
 */
inline bool isStorageUrl(const VerbatimURL & uri)
{
    try {
        auto parsed = uri.parsed();
        const auto & origin = storageOrigin();
        return parsed.scheme == origin.scheme && parsed.authority == origin.authority;
    } catch (BadURL &) {
        return false;
    }
}

/**
 * Checks that `urlStr` is an HTTPS endpoint for Google's global
 * `<service>.googleapis.com` or regional `<service>.<region>.rep.googleapis.com`
 * host, preventing an untrusted credential config from leaking tokens elsewhere.
 */
inline bool isAllowedGoogleEndpoint(const std::string & urlStr, std::string_view service)
{
    ParsedURL parsed;
    try {
        parsed = parseURL(urlStr);
    } catch (BadURL &) {
        return false;
    }
    if (parsed.scheme != "https" || !parsed.authority || parsed.authority->user || parsed.authority->password
        || parsed.authority->port)
        return false;

    const auto & host = parsed.authority->host;
    if (host == concatStrings(service, ".googleapis.com"))
        return true;

    auto prefix = concatStrings(service, ".");
    constexpr std::string_view suffix = ".rep.googleapis.com";
    if (host.size() <= prefix.size() + suffix.size() || !host.starts_with(prefix) || !host.ends_with(suffix))
        return false;

    auto region = std::string_view(host).substr(prefix.size(), host.size() - prefix.size() - suffix.size());
    return std::ranges::all_of(region, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    });
}

/**
 * Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`) into a
 * `system_clock::time_point`, or `std::nullopt` on invalid syntax or calendar date.
 */
inline std::optional<std::chrono::system_clock::time_point> parseRfc3339Utc(std::string_view text)
{
    if (text.size() < 20 || text[4] != '-' || text[7] != '-' || (text[10] != 'T' && text[10] != 't')
        || text[13] != ':' || text[16] != ':' || (text.back() != 'Z' && text.back() != 'z'))
        return std::nullopt;

    auto digits = [&](size_t pos, size_t len) -> std::optional<unsigned> {
        unsigned value = 0;
        for (size_t i = 0; i < len; ++i) {
            char c = text[pos + i];
            if (c < '0' || c > '9')
                return std::nullopt;
            value = (value * 10) + static_cast<unsigned>(c - '0');
        }
        return value;
    };

    auto year = digits(0, 4);
    auto month = digits(5, 2);
    auto day = digits(8, 2);
    auto hour = digits(11, 2);
    auto minute = digits(14, 2);
    auto second = digits(17, 2);
    if (!year || !month || !day || !hour || !minute || !second)
        return std::nullopt;
    if (*hour > 23 || *minute > 59 || *second > 60)
        return std::nullopt;

    if (text.size() > 20) {
        if (text[19] != '.' || text.size() == 21)
            return std::nullopt;
        for (size_t i = 20; i + 1 < text.size(); ++i)
            if (text[i] < '0' || text[i] > '9')
                return std::nullopt;
    }

    auto ymd = std::chrono::year{static_cast<int>(*year)} / std::chrono::month{*month} / std::chrono::day{*day};
    if (!ymd.ok())
        return std::nullopt;

    return std::chrono::sys_days{ymd} + std::chrono::hours{*hour} + std::chrono::minutes{*minute}
        + std::chrono::seconds{*second};
}

/** Extracts a required non-empty string field from a JSON object or throws `Error`. */
inline std::string requireNonEmptyString(const nlohmann::json & obj, const char * key, std::string_view context)
{
    auto it = obj.find(key);
    if (it == obj.end() || !it->is_string() || it->get_ref<const std::string &>().empty())
        throw Error("%s is missing non-empty string field '%s'", context, key);
    return it->get<std::string>();
}

/** Encodes key-value pairs as `application/x-www-form-urlencoded`. */
inline std::string formEncode(std::initializer_list<std::pair<std::string_view, std::string_view>> fields)
{
    std::string out;
    bool first = true;
    for (const auto & [key, value] : fields) {
        if (!first)
            out.push_back('&');
        first = false;
        out += percentEncode(key);
        out.push_back('=');
        out += percentEncode(value);
    }
    return out;
}

/**
 * Converts `gs://bucket/prefix` to the path-style Cloud Storage XML API URL
 * `https://storage.googleapis.com/bucket/prefix`.
 */
inline ParsedURL toHttpsUrl(const ParsedURL & url)
{
    if (!url.authority || url.authority->host.empty())
        throw UsageError("'%s' is missing a bucket name", url.to_string());
    if (url.authority->user || url.authority->password || url.authority->port)
        throw UsageError("'%s' must not contain userinfo or a port", url.to_string());
    if (!url.query.empty() || !url.fragment.empty())
        throw UsageError("'%s' must not contain a query string or fragment", url.to_string());

    auto https = storageOrigin();
    https.path = {"", url.authority->host};
    for (size_t i = 0; i < url.path.size(); ++i)
        if (i > 0 || !url.path[i].empty())
            https.path.push_back(url.path[i]);
    return https;
}

/**
 * Parses and validates a Google Cloud Workload Identity Federation
 * (`external_account`) credential configuration JSON document.
 */
inline ExternalAccountConfig
parseExternalAccountConfig(std::string_view raw, const std::filesystem::path & credPath)
{
    auto pathStr = credPath.string();
    auto context = fmt("credential file '%s'", pathStr);
    auto config = nlohmann::json::parse(raw, nullptr, /* allow_exceptions = */ false);
    if (!config.is_object())
        throw Error("%s is not a JSON object", context);

    auto type = requireNonEmptyString(config, "type", context);
    if (type != "external_account")
        throw Error("unsupported credential type '%s' in '%s' (only 'external_account' is supported)", type, pathStr);

    ExternalAccountConfig out;
    out.audience = requireNonEmptyString(config, "audience", context);
    out.subjectTokenType = requireNonEmptyString(config, "subject_token_type", context);
    out.tokenUrl = requireNonEmptyString(config, "token_url", context);
    if (!isAllowedGoogleEndpoint(out.tokenUrl, "sts"))
        throw Error("refusing token_url '%s' in '%s': must be a Google STS HTTPS endpoint", out.tokenUrl, pathStr);

    if (auto impIt = config.find("service_account_impersonation_url"); impIt != config.end() && !impIt->is_null()) {
        if (!impIt->is_string())
            throw Error("service_account_impersonation_url in '%s' must be a string", pathStr);
        out.impersonationUrl = impIt->get<std::string>();
        if (!out.impersonationUrl.empty() && !isAllowedGoogleEndpoint(out.impersonationUrl, "iamcredentials"))
            throw Error(
                "refusing service_account_impersonation_url '%s' in '%s': must be a Google IAM Credentials HTTPS endpoint",
                out.impersonationUrl,
                pathStr);
    }

    if (auto optsIt = config.find("service_account_impersonation"); optsIt != config.end() && optsIt->is_object()) {
        if (auto lifeIt = optsIt->find("token_lifetime_seconds");
            lifeIt != optsIt->end() && lifeIt->is_number_integer() && lifeIt->get<int64_t>() > 0)
            out.tokenLifetimeSeconds = lifeIt->get<int64_t>();
    }

    auto sourceIt = config.find("credential_source");
    if (sourceIt == config.end() || !sourceIt->is_object())
        throw Error("%s is missing object field 'credential_source'", context);

    const auto & source = *sourceIt;
    auto fileIt = source.find("file");
    auto urlIt = source.find("url");
    bool hasFile = fileIt != source.end() && !fileIt->is_null();
    bool hasUrl = urlIt != source.end() && !urlIt->is_null();
    if (hasFile == hasUrl)
        throw Error("credential_source in '%s' must specify exactly one of 'file' or 'url'", pathStr);

    if (hasFile) {
        if (!fileIt->is_string() || fileIt->get_ref<const std::string &>().empty())
            throw Error("credential_source.file in '%s' must be a non-empty string", pathStr);
        out.sourceFile = fileIt->get<std::string>();
    } else {
        if (!urlIt->is_string() || urlIt->get_ref<const std::string &>().empty())
            throw Error("credential_source.url in '%s' must be a non-empty string", pathStr);
        out.sourceUrl = urlIt->get<std::string>();
        if (auto headersIt = source.find("headers"); headersIt != source.end() && !headersIt->is_null()) {
            if (!headersIt->is_object())
                throw Error("credential_source.headers in '%s' must be an object", pathStr);
            for (const auto & [name, val] : headersIt->items()) {
                if (!val.is_string())
                    throw Error("credential_source.headers['%s'] in '%s' must be a string", name, pathStr);
                out.sourceHeaders.emplace_back(name, val.get<std::string>());
            }
        }
    }

    if (auto fmtIt = source.find("format"); fmtIt != source.end() && !fmtIt->is_null()) {
        if (!fmtIt->is_object())
            throw Error("credential_source.format in '%s' must be an object", pathStr);
        auto formatType = requireNonEmptyString(*fmtIt, "type", fmt("credential_source.format in '%s'", pathStr));
        if (formatType == "json") {
            out.jsonFormat = true;
            out.subjectTokenFieldName = requireNonEmptyString(
                *fmtIt, "subject_token_field_name", fmt("credential_source.format in '%s'", pathStr));
        } else if (formatType != "text") {
            throw Error("unsupported credential_source.format.type '%s' in '%s'", formatType, pathStr);
        }
    }

    return out;
}

/** Extracts the raw subject token from a WIF credential source payload (`text` or `json`). */
inline std::string
extractSubjectToken(std::string_view raw, const ExternalAccountConfig & cfg, const std::filesystem::path & credPath)
{
    std::string subjectToken;
    if (!cfg.jsonFormat) {
        subjectToken = std::string{trim(raw)};
    } else {
        auto parsed = nlohmann::json::parse(raw, nullptr, /* allow_exceptions = */ false);
        if (!parsed.is_object())
            throw Error("WIF subject token response for '%s' is not a JSON object", credPath.string());
        subjectToken = requireNonEmptyString(parsed, cfg.subjectTokenFieldName.c_str(), "WIF subject token JSON");
    }

    if (subjectToken.empty())
        throw Error("WIF subject token from '%s' is empty", credPath.string());
    return subjectToken;
}

/** Validates an integer `expires_in` field within `(0, maxTokenLifetimeSeconds]`. */
inline std::chrono::seconds parseExpiresIn(const nlohmann::json & obj, std::string_view context)
{
    auto it = obj.find("expires_in");
    if (it == obj.end() || !it->is_number_integer())
        throw Error("%s is missing integer 'expires_in'", context);
    auto seconds = it->get<int64_t>();
    if (seconds <= 0 || seconds > maxTokenLifetimeSeconds)
        throw Error("%s has out-of-range 'expires_in': %d", context, seconds);
    return std::chrono::seconds{seconds};
}

/** Parses a GCE metadata server token JSON response. */
inline Token parseMetadataTokenResponse(std::string_view raw, std::chrono::steady_clock::time_point now)
{
    auto context = fmt("metadata server response from '%s'", metadataTokenUrl);
    auto json = nlohmann::json::parse(raw, nullptr, /* allow_exceptions = */ false);
    if (!json.is_object())
        throw Error("%s is not a JSON object", context);

    auto accessToken = requireNonEmptyString(json, "access_token", context);
    auto lifetime = parseExpiresIn(json, context);
    return Token{
        .value = std::move(accessToken),
        .expiresAt = now + lifetime,
    };
}

/** Parses a Google STS (RFC 8693) token exchange JSON response. */
inline Token parseStsTokenResponse(
    std::string_view raw, std::string_view tokenUrl, bool needExpiry, std::chrono::steady_clock::time_point now)
{
    auto context = fmt("STS response from '%s'", tokenUrl);
    auto json = nlohmann::json::parse(raw, nullptr, /* allow_exceptions = */ false);
    if (!json.is_object())
        throw Error("%s is not a JSON object", context);

    auto accessToken = requireNonEmptyString(json, "access_token", context);
    if (!needExpiry)
        return Token{.value = std::move(accessToken), .expiresAt = now};

    return Token{
        .value = std::move(accessToken),
        .expiresAt = now + parseExpiresIn(json, context),
    };
}

/** Serializes the JSON request body for IAM Credentials `generateAccessToken`. */
inline std::string buildImpersonationRequestBody(const ExternalAccountConfig & cfg)
{
    nlohmann::json body = {{"scope", nlohmann::json::array({std::string{cloudPlatformScope}})}};
    if (cfg.tokenLifetimeSeconds)
        body["lifetime"] = std::to_string(*cfg.tokenLifetimeSeconds) + "s";
    return body.dump();
}

/** Parses an IAM Credentials `generateAccessToken` response and computes its steady-clock expiry. */
inline Token parseImpersonationResponse(
    std::string_view raw,
    std::string_view impUrl,
    std::chrono::steady_clock::time_point now,
    std::chrono::system_clock::time_point sysNow)
{
    auto json = nlohmann::json::parse(raw, nullptr, /* allow_exceptions = */ false);
    if (!json.is_object())
        throw Error("IAM Credentials response from '%s' is not a JSON object", impUrl);

    auto context = fmt("IAM Credentials response from '%s'", impUrl);
    auto accessToken = requireNonEmptyString(json, "accessToken", context);
    auto expireTimeStr = requireNonEmptyString(json, "expireTime", context);
    auto expireSys = parseRfc3339Utc(expireTimeStr);
    if (!expireSys)
        throw Error("IAM Credentials response from '%s' has invalid expireTime '%s'", impUrl, expireTimeStr);

    auto remaining = *expireSys - sysNow;
    return Token{
        .value = std::move(accessToken),
        .expiresAt = now + std::chrono::duration_cast<std::chrono::steady_clock::duration>(remaining),
    };
}

} // namespace nix_plugin_gcs
