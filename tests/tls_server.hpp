// A server for tests that speaks TLS. Its certificate is for localhost, model.test and *.model.test.
//
//     TlsServer server([](TlsConnection& c) {
//         (void)c.read_request();
//         (void)c.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
//     });
//     proteus::HttpClient http;
//     http.set_ca_bundle_pem(kTestCertificate);
//
// Every connection has a thread of its own. The server half of mbedTLS is only in development builds.
#pragma once

#include "support.hpp"

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#include <atomic>
#include <cstdlib>
#include <functional>
#include <list>
#include <mutex>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>

inline constexpr char kTestCertificate[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBuDCCAV6gAwIBAgIUKasgfdgt2xoMNtHB0b2K+DSGKaQwCgYIKoZIzj0EAwIw\n"
    "HjEcMBoGA1UEAwwTUHJvdGV1cyB0ZXN0IHNlcnZlcjAgFw0yMDAxMDEwMDAwMDBa\n"
    "GA8yMTIwMDEwMTAwMDAwMFowHjEcMBoGA1UEAwwTUHJvdGV1cyB0ZXN0IHNlcnZl\n"
    "cjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLQY+NCbOlGHEdlrh3OG56Ra5moq\n"
    "n0dzhzhCXJIy94ut1eth45cN70Dj8s7tDUA9JhaHXNiNpCxNXhF6R7cxv5GjeDB2\n"
    "MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgKEMDQGA1UdEQQtMCuCCWxv\n"
    "Y2FsaG9zdIIKbW9kZWwudGVzdIIMKi5tb2RlbC50ZXN0hwR/AAABMB0GA1UdDgQW\n"
    "BBQQ62qhiYnfbP1yUxZ0JWfBpraV4zAKBggqhkjOPQQDAgNIADBFAiEAwPSBawDo\n"
    "hHFUR5ibPIlvMOkZSFAHUwiQUMZivHxtnmICIGY6dj70q7dMGAe1yZPcaPri9jfD\n"
    "cJazEruS0AN+NAit\n"
    "-----END CERTIFICATE-----\n";

// The key of that certificate. It is made for these tests and protects nothing.
inline constexpr unsigned char kTestKey[32] = {
    0x69, 0xea, 0x22, 0x15, 0x9a, 0x69, 0xdb, 0xa6, 0x6c, 0xa7, 0xe6, 0xa0, 0xee, 0x86, 0x23, 0xf0,
    0x03, 0x4a, 0x10, 0x0d, 0x87, 0x50, 0x55, 0xf7, 0xe5, 0xf2, 0xf9, 0x9a, 0x53, 0x64, 0xd2, 0xd6};

class TlsConnection {
public:
    explicit TlsConnection(int fd) : fd_(fd) {
        mbedtls_entropy_init(&entropy_);
        mbedtls_ctr_drbg_init(&random_);
        mbedtls_x509_crt_init(&certificate_);
        mbedtls_pk_init(&key_);
        mbedtls_ssl_config_init(&config_);
        mbedtls_ssl_init(&ssl_);
    }
    ~TlsConnection() {
        mbedtls_ssl_free(&ssl_);
        mbedtls_ssl_config_free(&config_);
        mbedtls_pk_free(&key_);
        mbedtls_x509_crt_free(&certificate_);
        mbedtls_ctr_drbg_free(&random_);
        mbedtls_entropy_free(&entropy_);
    }
    TlsConnection(const TlsConnection&) = delete;
    TlsConnection& operator=(const TlsConnection&) = delete;

    bool handshake() {
        const auto* pem = reinterpret_cast<const unsigned char*>(kTestCertificate);
        if (mbedtls_ctr_drbg_seed(&random_, mbedtls_entropy_func, &entropy_, nullptr, 0) != 0 ||
            mbedtls_x509_crt_parse(&certificate_, pem, sizeof(kTestCertificate)) != 0 ||
            mbedtls_pk_setup(&key_, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) != 0 ||
            mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key_), kTestKey, sizeof(kTestKey)) != 0 ||
            mbedtls_ecp_keypair_calc_public(mbedtls_pk_ec(key_), mbedtls_ctr_drbg_random, &random_) != 0 ||
            mbedtls_ssl_config_defaults(&config_, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) != 0 ||
            mbedtls_ssl_conf_own_cert(&config_, &certificate_, &key_) != 0) {
            return false;
        }
        mbedtls_ssl_conf_rng(&config_, mbedtls_ctr_drbg_random, &random_);
        if (mbedtls_ssl_setup(&ssl_, &config_) != 0) return false;
        mbedtls_ssl_set_bio(&ssl_, &fd_, send_bytes, recv_bytes, nullptr);
        return mbedtls_ssl_handshake(&ssl_) == 0;
    }

    // One whole request, with its body. Empty when the client has closed the connection.
    std::string read_request() {
        std::string raw;
        char buf[4096];
        while (true) {
            const size_t head = raw.find("\r\n\r\n");
            if (head != std::string::npos) {
                const size_t length = raw.find("Content-Length: ");
                const size_t body = length < head ? std::strtoull(raw.c_str() + length + 16, nullptr, 10) : 0;
                if (raw.size() >= head + 4 + body) return raw;
            }
            const int n = mbedtls_ssl_read(&ssl_, reinterpret_cast<unsigned char*>(buf), sizeof(buf));
            if (n <= 0) return "";
            raw.append(buf, static_cast<size_t>(n));
        }
    }

    bool write(std::string_view data) {
        while (!data.empty()) {
            const int n = mbedtls_ssl_write(&ssl_, reinterpret_cast<const unsigned char*>(data.data()), data.size());
            if (n <= 0) return false;
            data.remove_prefix(static_cast<size_t>(n));
        }
        return true;
    }

private:
    static int send_bytes(void* fd, const unsigned char* data, size_t size) {
        const ssize_t n = send(*static_cast<int*>(fd), data, size, 0);
        return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : static_cast<int>(n);
    }
    static int recv_bytes(void* fd, unsigned char* data, size_t size) {
        const ssize_t n = recv_some(*static_cast<int*>(fd), data, size);
        return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : static_cast<int>(n);
    }

    int fd_;
    mbedtls_entropy_context entropy_;
    mbedtls_ctr_drbg_context random_;
    mbedtls_x509_crt certificate_;
    mbedtls_pk_context key_;
    mbedtls_ssl_config config_;
    mbedtls_ssl_context ssl_;
};

class TlsServer {
public:
    explicit TlsServer(std::function<void(TlsConnection&)> serve) : serve_(std::move(serve)) {
        (void)psa_crypto_init();
        srv_ = create_loopback_listener(port_);
        acceptor_ = std::thread([this] { run(); });
    }
    ~TlsServer() {
        stop_.store(true);
        acceptor_.join();
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (const int fd : open_) shutdown(fd, SHUT_RDWR);  // ends a thread that still waits for its client
        }
        for (std::thread& t : threads_) t.join();
        close(srv_);
    }

    int port() const { return port_; }
    std::string url() const { return "https://localhost:" + std::to_string(port_) + "/"; }

private:
    void run() {
        while (!stop_.load()) {
            struct pollfd pfd {srv_, POLLIN, 0};
            if (poll(&pfd, 1, 20) <= 0) continue;
            const int fd = accept_client(srv_);
            if (fd < 0) continue;
            std::lock_guard<std::mutex> lk(mu_);
            open_.push_back(fd);
            threads_.emplace_back([this, fd] {
                {
                    TlsConnection connection(fd);
                    if (connection.handshake()) serve_(connection);
                }
                std::lock_guard<std::mutex> done(mu_);
                open_.remove(fd);
                close(fd);
            });
        }
    }

    std::function<void(TlsConnection&)> serve_;
    std::mutex mu_;
    std::list<int> open_;
    std::list<std::thread> threads_;
    std::atomic<bool> stop_{false};
    std::thread acceptor_;
    int port_ = 0;
    int srv_ = -1;
};
