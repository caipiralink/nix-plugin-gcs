/* Standalone C++ unit tests for pure URL, timestamp, and credential helpers.
   Built and run under AddressSanitizer and UndefinedBehaviorSanitizer. */

#include <chrono>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>

#include "helpers.hh"

namespace {

using namespace nix;
using namespace nix_plugin_gcs;

int failed = 0;

void check(bool condition, std::string_view expr, int line)
{
    if (!condition) {
        std::cerr << "FAIL line " << line << ": " << expr << '\n';
        ++failed;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

template<typename Fn>
void checkThrows(Fn && fn, std::string_view needle, int line)
{
    try {
        fn();
        std::cerr << "FAIL line " << line << ": expected exception containing '" << needle << "', got none\n";
        ++failed;
    } catch (const std::exception & e) {
        std::string_view what{e.what()};
        if (what.find(needle) == std::string_view::npos) {
            std::cerr << "FAIL line " << line << ": expected '" << needle << "' in '" << what << "'\n";
            ++failed;
        }
    }
}

#define CHECK_THROWS(expr, needle) checkThrows([&] { (void) (expr); }, (needle), __LINE__)

void testResolveCredentialsFile()
{
    using P = std::filesystem::path;
    auto r1 = resolveCredentialsFile(P{"/store.json"}, P{"/global.json"}, std::string{"/env.json"});
    CHECK(r1 && *r1 == P{"/store.json"});

    auto r2 = resolveCredentialsFile(std::nullopt, P{"/global.json"}, std::string{"/env.json"});
    CHECK(r2 && *r2 == P{"/global.json"});

    auto r3 = resolveCredentialsFile(P{""}, P{"/global.json"}, std::string{"/env.json"});
    CHECK(r3 && *r3 == P{"/global.json"});

    auto r4 = resolveCredentialsFile(std::nullopt, std::nullopt, std::string{"/env.json"});
    CHECK(r4 && *r4 == P{"/env.json"});

    auto r5 = resolveCredentialsFile(std::nullopt, P{""}, std::string{"/env.json"});
    CHECK(r5 && *r5 == P{"/env.json"});

    auto r6 = resolveCredentialsFile(std::nullopt, std::nullopt, std::string{""});
    CHECK(!r6.has_value());

    auto r7 = resolveCredentialsFile(std::nullopt, std::nullopt, std::nullopt);
    CHECK(!r7.has_value());
}

void testStorageUrl()
{
    using namespace std::string_view_literals;
    CHECK(isStorageUrl(VerbatimURL{"https://storage.googleapis.com/bucket/cache/nix-cache-info"sv}));
    CHECK(isStorageUrl(VerbatimURL{"https://storage.googleapis.com/other-bucket/nar/abc.nar.zst?alt=media"sv}));
    CHECK(!isStorageUrl(VerbatimURL{"http://storage.googleapis.com/bucket/cache/nix-cache-info"sv}));
    CHECK(!isStorageUrl(VerbatimURL{"https://storage.googleapis.com:443/bucket/cache"sv}));
    CHECK(!isStorageUrl(VerbatimURL{"https://user@storage.googleapis.com/bucket/cache"sv}));
    CHECK(!isStorageUrl(VerbatimURL{"https://storage.googleapis.com.evil.example/bucket/cache"sv}));
    CHECK(!isStorageUrl(VerbatimURL{"https://elsewhere.example/bucket/cache"sv}));
    CHECK(!isStorageUrl(VerbatimURL{"not a url"sv}));
}

void testAllowedGoogleEndpoint()
{
    CHECK(isAllowedGoogleEndpoint("https://sts.googleapis.com/v1/token", "sts"));
    CHECK(isAllowedGoogleEndpoint("https://sts.asia-northeast1.rep.googleapis.com/v1/token", "sts"));
    CHECK(isAllowedGoogleEndpoint("https://sts.a0z-9.rep.googleapis.com/v1/token", "sts"));
    CHECK(isAllowedGoogleEndpoint("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@b:generateAccessToken", "iamcredentials"));
    CHECK(isAllowedGoogleEndpoint("https://iamcredentials.us-east4.rep.googleapis.com/v1/a:generateAccessToken", "iamcredentials"));

    CHECK(!isAllowedGoogleEndpoint("http://sts.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https:/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://sts.googleapis.com:443/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://user@sts.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://:pass@sts.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://sts.googleapis.com.evil.example/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://foo.us-east1.rep.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://sts..rep.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://sts.a.b.rep.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://sts.US-EAST1.rep.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://iamcredentials.googleapis.com/v1/token", "sts"));
    CHECK(!isAllowedGoogleEndpoint("https://sts.googleapis.com/v1/token", "iamcredentials"));
    CHECK(!isAllowedGoogleEndpoint("not a url", "sts"));
}

void testParseRfc3339Utc()
{
    auto t1 = parseRfc3339Utc("2026-11-30T15:30:45Z");
    CHECK(t1.has_value());
    auto expected = std::chrono::sys_days{std::chrono::year{2026} / std::chrono::month{11} / std::chrono::day{30}}
        + std::chrono::hours{15} + std::chrono::minutes{30} + std::chrono::seconds{45};
    CHECK(t1 && *t1 == expected);

    auto t2 = parseRfc3339Utc("2026-11-30t15:30:45.123456789z");
    CHECK(t2 && *t2 == expected);

    CHECK(parseRfc3339Utc("2024-02-29T23:59:60Z").has_value());
    CHECK(parseRfc3339Utc("2024-02-29T23:59:59Z").has_value());
    CHECK(!parseRfc3339Utc("2025-02-29T00:00:00Z").has_value());
    CHECK(!parseRfc3339Utc("2026-13-01T00:00:00Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T24:00:00Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:60:00Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:30:61Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:30:45.Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:30:45.a1Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:30:45.12aZ").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30 15:30:45Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:30:45+09:00").has_value());
    CHECK(!parseRfc3339Utc("202a-11-30T15:30:45Z").has_value());
    CHECK(!parseRfc3339Utc("2026-1a-30T15:30:45Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-3aT15:30:45Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T1a:30:45Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:3a:45Z").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:30:4aZ").has_value());
    CHECK(!parseRfc3339Utc("2026-11-30T15:30:4Z").has_value());
    CHECK(!parseRfc3339Utc("").has_value());
}

void testFormEncode()
{
    auto encoded = formEncode({
        {"grant_type", stsGrantType},
        {"scope", cloudPlatformScope},
        {"empty", ""},
    });
    CHECK(encoded == "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fcloud-platform&empty=");
}

void testToHttpsUrl()
{
    auto u1 = toHttpsUrl(parseURL("gs://my-bucket"));
    CHECK(u1.to_string() == "https://storage.googleapis.com/my-bucket");

    auto u2 = toHttpsUrl(parseURL("gs://my-bucket/cache/sub"));
    CHECK(u2.to_string() == "https://storage.googleapis.com/my-bucket/cache/sub");

    auto u3 = toHttpsUrl(parseURL("gs://my-bucket/"));
    CHECK(u3.to_string() == "https://storage.googleapis.com/my-bucket/");

    CHECK_THROWS(toHttpsUrl(parseURL("gs:///no-bucket")), "missing a bucket name");
    CHECK_THROWS(toHttpsUrl(parseURL("gs:/no-authority")), "missing a bucket name");
    CHECK_THROWS(toHttpsUrl(parseURL("gs://user@my-bucket/cache")), "userinfo or a port");
    CHECK_THROWS(toHttpsUrl(parseURL("gs://:pass@my-bucket/cache")), "userinfo or a port");
    CHECK_THROWS(toHttpsUrl(parseURL("gs://my-bucket:443/cache")), "userinfo or a port");
    CHECK_THROWS(toHttpsUrl(parseURL("gs://my-bucket/cache?a=1")), "query string or fragment");
    CHECK_THROWS(toHttpsUrl(parseURL("gs://my-bucket/cache#frag")), "query string or fragment");
}

void testExternalAccountConfig()
{
    std::filesystem::path credPath{"/run/wif/credentials.json"};

    auto fileCfg = parseExternalAccountConfig(
        R"({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token",
            "credential_source": { "file": "/run/wif/token" }
        })",
        credPath);
    CHECK(fileCfg.sourceFile && *fileCfg.sourceFile == "/run/wif/token");
    CHECK(!fileCfg.sourceUrl.has_value());
    CHECK(!fileCfg.jsonFormat);
    CHECK(fileCfg.impersonationUrl.empty());

    auto urlCfg = parseExternalAccountConfig(
        R"({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.asia-northeast1.rep.googleapis.com/v1/token",
            "service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@b:generateAccessToken",
            "service_account_impersonation": { "token_lifetime_seconds": 1800 },
            "credential_source": {
                "url": "https://oidc.example/token",
                "headers": { "Metadata": "true" },
                "format": { "type": "json", "subject_token_field_name": "value" }
            }
        })",
        credPath);
    CHECK(urlCfg.sourceUrl && *urlCfg.sourceUrl == "https://oidc.example/token");
    CHECK(urlCfg.sourceHeaders.size() == 1 && urlCfg.sourceHeaders[0].first == "Metadata" && urlCfg.sourceHeaders[0].second == "true");
    CHECK(urlCfg.jsonFormat && urlCfg.subjectTokenFieldName == "value");
    CHECK(urlCfg.tokenLifetimeSeconds && *urlCfg.tokenLifetimeSeconds == 1800);

    auto body = nlohmann::json::parse(buildImpersonationRequestBody(urlCfg));
    CHECK(body["lifetime"] == "1800s");
    CHECK(body["scope"].is_array() && body["scope"][0] == cloudPlatformScope);

    auto bodyNoLife = nlohmann::json::parse(buildImpersonationRequestBody(fileCfg));
    CHECK(!bodyNoLife.contains("lifetime"));

    auto nullFieldsCfg = parseExternalAccountConfig(
        R"({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token",
            "service_account_impersonation_url": null,
            "service_account_impersonation": { "token_lifetime_seconds": 0 },
            "credential_source": { "file": null, "url": "https://oidc.example/token", "headers": null, "format": null }
        })",
        credPath);
    CHECK(nullFieldsCfg.impersonationUrl.empty());
    CHECK(!nullFieldsCfg.tokenLifetimeSeconds.has_value());
    CHECK(nullFieldsCfg.sourceUrl && *nullFieldsCfg.sourceUrl == "https://oidc.example/token");

    auto emptyImpCfg = parseExternalAccountConfig(
        R"({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token",
            "service_account_impersonation_url": "",
            "service_account_impersonation": "ignored",
            "credential_source": { "file": "/run/wif/token", "url": null, "format": { "type": "text" } }
        })",
        credPath);
    CHECK(emptyImpCfg.impersonationUrl.empty());
    CHECK(!emptyImpCfg.jsonFormat);

    auto badLifeCfg = parseExternalAccountConfig(
        R"({
            "type": "external_account",
            "audience": "a",
            "subject_token_type": "t",
            "token_url": "https://sts.googleapis.com/v1/token",
            "service_account_impersonation": { "token_lifetime_seconds": "1800" },
            "credential_source": { "file": "/run/wif/token" }
        })",
        credPath);
    CHECK(!badLifeCfg.tokenLifetimeSeconds.has_value());

    CHECK_THROWS(parseExternalAccountConfig("not json", credPath), "not a JSON object");
    CHECK_THROWS(parseExternalAccountConfig(R"({"type":"service_account"})", credPath), "only 'external_account'");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":123,"subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/x"}})",
            credPath),
        "missing non-empty string field");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/x"}})",
            credPath),
        "missing non-empty string field");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://evil.example/v1/token","credential_source":{"file":"/x"}})",
            credPath),
        "refusing token_url");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","service_account_impersonation_url":123,"credential_source":{"file":"/x"}})",
            credPath),
        "must be a string");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","service_account_impersonation_url":"https://evil.example/x","credential_source":{"file":"/x"}})",
            credPath),
        "refusing service_account_impersonation_url");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":"not-obj"})",
            credPath),
        "missing object field");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/x","url":"https://oidc.example"}})",
            credPath),
        "exactly one of 'file' or 'url'");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"environment_id":"aws1"}})",
            credPath),
        "exactly one of 'file' or 'url'");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":123}})",
            credPath),
        "non-empty string");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":""}})",
            credPath),
        "non-empty string");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"url":123}})",
            credPath),
        "non-empty string");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"url":""}})",
            credPath),
        "non-empty string");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"url":"https://oidc.example","headers":[]}})",
            credPath),
        "must be an object");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"url":"https://oidc.example","headers":{"X":123}}})",
            credPath),
        "must be a string");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/x","format":"text"}})",
            credPath),
        "must be an object");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/x","format":{"type":"xml"}}})",
            credPath),
        "unsupported credential_source.format.type");
    CHECK_THROWS(
        parseExternalAccountConfig(
            R"({"type":"external_account","audience":"a","subject_token_type":"t","token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/x","format":{"type":"json"}}})",
            credPath),
        "subject_token_field_name");
}

void testExtractSubjectToken()
{
    std::filesystem::path credPath{"/run/wif/credentials.json"};
    ExternalAccountConfig textCfg;
    CHECK(extractSubjectToken("  tok.abc\r\n", textCfg, credPath) == "tok.abc");
    CHECK_THROWS(extractSubjectToken("  \n\t ", textCfg, credPath), "is empty");

    ExternalAccountConfig jsonCfg;
    jsonCfg.jsonFormat = true;
    jsonCfg.subjectTokenFieldName = "value";
    CHECK(extractSubjectToken(R"({"value":"tok.json"})", jsonCfg, credPath) == "tok.json");
    CHECK_THROWS(extractSubjectToken(R"({"other":"x"})", jsonCfg, credPath), "missing non-empty string field");
    CHECK_THROWS(extractSubjectToken("not json", jsonCfg, credPath), "not a JSON object");
}

void testTokenResponses()
{
    auto now = std::chrono::steady_clock::now();

    auto meta = parseMetadataTokenResponse(R"({"access_token":"ya29.m","expires_in":3600})", now);
    CHECK(meta.value == "ya29.m");
    CHECK(meta.expiresAt == now + std::chrono::seconds{3600});
    CHECK(parseMetadataTokenResponse(R"({"access_token":"ya29.m","expires_in":1})", now).expiresAt
        == now + std::chrono::seconds{1});
    CHECK(parseMetadataTokenResponse(R"({"access_token":"ya29.m","expires_in":31536000})", now).expiresAt
        == now + std::chrono::seconds{maxTokenLifetimeSeconds});
    CHECK_THROWS(parseMetadataTokenResponse(R"({"access_token":"","expires_in":3600})", now), "missing non-empty string field");
    CHECK_THROWS(parseMetadataTokenResponse(R"({"access_token":123,"expires_in":3600})", now), "missing non-empty string field");
    CHECK_THROWS(parseMetadataTokenResponse(R"({"access_token":"x","expires_in":"60"})", now), "missing integer 'expires_in'");
    CHECK_THROWS(parseMetadataTokenResponse(R"({"access_token":"x","expires_in":0})", now), "out-of-range 'expires_in'");
    CHECK_THROWS(parseMetadataTokenResponse(R"({"access_token":"x","expires_in":-10})", now), "out-of-range 'expires_in'");
    CHECK_THROWS(parseMetadataTokenResponse(R"({"access_token":"x","expires_in":31536001})", now), "out-of-range 'expires_in'");
    CHECK_THROWS(parseMetadataTokenResponse(R"({"access_token":"x"})", now), "missing integer 'expires_in'");
    CHECK_THROWS(parseMetadataTokenResponse("[]", now), "not a JSON object");
    CHECK_THROWS(parseMetadataTokenResponse("bad", now), "not a JSON object");

    auto sts1 = parseStsTokenResponse(R"({"access_token":"ya29.s","expires_in":1200})", "https://sts.googleapis.com/v1/token", true, now);
    CHECK(sts1.value == "ya29.s" && sts1.expiresAt == now + std::chrono::seconds{1200});
    auto sts2 = parseStsTokenResponse(R"({"access_token":"ya29.s"})", "https://sts.googleapis.com/v1/token", false, now);
    CHECK(sts2.value == "ya29.s");
    CHECK_THROWS(parseStsTokenResponse("[]", "https://sts.googleapis.com/v1/token", true, now), "not a JSON object");
    CHECK_THROWS(parseStsTokenResponse(R"({"access_token":"ya29.s"})", "https://sts.googleapis.com/v1/token", true, now), "missing integer 'expires_in'");
    CHECK_THROWS(parseStsTokenResponse(R"({"access_token":"ya29.s","expires_in":"60"})", "https://sts.googleapis.com/v1/token", true, now), "missing integer 'expires_in'");
    CHECK_THROWS(parseStsTokenResponse(R"({"access_token":"ya29.s","expires_in":0})", "https://sts.googleapis.com/v1/token", true, now), "out-of-range 'expires_in'");

    auto sysNow = std::chrono::sys_days{std::chrono::year{2026} / std::chrono::month{11} / std::chrono::day{30}}
        + std::chrono::hours{12};
    auto imp = parseImpersonationResponse(
        R"({"accessToken":"ya29.i","expireTime":"2026-11-30T13:00:00.500Z"})",
        "https://iamcredentials.googleapis.com/v1/x:generateAccessToken",
        now,
        sysNow);
    CHECK(imp.value == "ya29.i");
    CHECK(imp.expiresAt == now + std::chrono::hours{1});
    CHECK_THROWS(
        parseImpersonationResponse("[]", "https://iamcredentials.googleapis.com/v1/x", now, sysNow),
        "not a JSON object");
    CHECK_THROWS(
        parseImpersonationResponse(R"({"accessToken":"ya29.i","expireTime":"bad"})", "https://iamcredentials.googleapis.com/v1/x", now, sysNow),
        "invalid expireTime");
}

} // namespace

int main()
try {
    testResolveCredentialsFile();
    testStorageUrl();
    testAllowedGoogleEndpoint();
    testParseRfc3339Utc();
    testFormEncode();
    testToHttpsUrl();
    testExternalAccountConfig();
    testExtractSubjectToken();
    testTokenResponses();

    if (failed != 0) {
        std::cerr << failed << " check(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "all unit checks passed\n";
    return EXIT_SUCCESS;
} catch (const std::exception & e) {
    std::cerr << "unhandled exception: " << e.what() << '\n';
    return EXIT_FAILURE;
}
