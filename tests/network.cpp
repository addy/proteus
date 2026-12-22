// Connections: HTTPS from many threads at once.

#include "support.hpp"
#include "tls_server.hpp"

#include "net/http_client.hpp"

#include <atomic>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace {

// --- HTTPS ---

// All connections share the state of the crypto library, so it needs its locks.
TEST(https_from_many_threads) {
    TlsServer server([](TlsConnection& c) {
        (void)c.read_request();
        (void)c.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
    });
    proteus::HttpClient http;
    http.set_ca_bundle_pem(kTestCertificate);

    constexpr int kThreads = 8;
    constexpr int kRequests = 25;  // of each thread
    std::atomic<int> answered{0};
    std::mutex mu;
    std::set<std::string> errors;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < kRequests; ++i) {
                proteus::HttpRequest request;
                request.url = server.url();
                request.headers = {{"Connection", "close"}};  // so that every request makes a new connection
                const auto answer = http.request(request);
                if (answer.ok() && answer.value->body == "hi") {
                    ++answered;
                    continue;
                }
                std::lock_guard<std::mutex> lk(mu);
                errors.insert(answer.ok() ? "another answer: " + answer.value->body : answer.error->message);
            }
        });
    }
    for (std::thread& t : threads) t.join();
    std::string what = std::to_string(answered.load()) + " of " + std::to_string(kThreads * kRequests) + " answered";
    for (const std::string& error : errors) what += "; " + error;
    CHECK_CASE(answered.load() == kThreads * kRequests, what);
}

// The same, but thousands of times in a moment: each TLS 1.3 connection keeps its keys in slots that all
// threads share. The test above may miss a race there, this one doesn't.
TEST(keys_from_many_threads) {
    EXPECT_EQ(psa_crypto_init(), PSA_SUCCESS);
    std::atomic<int> failed{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&failed, t] {
            for (int i = 0; i < 2000; ++i) {
                psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
                psa_set_key_type(&attributes, PSA_KEY_TYPE_DERIVE);
                psa_set_key_algorithm(&attributes, PSA_ALG_HKDF(PSA_ALG_SHA_256));
                psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
                const std::string secret = "key " + std::to_string(i) + " of thread " + std::to_string(t);
                char stored[64] = {};
                size_t size = 0;
                psa_key_id_t key = 0;
                const bool ok =
                    psa_import_key(&attributes, reinterpret_cast<const uint8_t*>(secret.data()), secret.size(), &key) ==
                        PSA_SUCCESS &&
                    psa_export_key(key, reinterpret_cast<uint8_t*>(stored), sizeof(stored), &size) == PSA_SUCCESS &&
                    std::string(stored, size) == secret && psa_destroy_key(key) == PSA_SUCCESS;
                if (!ok) ++failed;
            }
        });
    }
    for (std::thread& t : threads) t.join();
    CHECK_CASE(failed.load() == 0, std::to_string(failed.load()) + " of 16000 keys were lost or mixed up");
}

}  // namespace
