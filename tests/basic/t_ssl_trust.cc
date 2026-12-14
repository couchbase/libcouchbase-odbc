/* -*- Mode: C++; tab-width: 4; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/*
 *     Copyright 2026 Couchbase, Inc.
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 */

#include "config.h"
#include "internal.h"

#include <gtest/gtest.h>

#ifndef LCB_NO_SSL

#include <lcbio/ssl.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

/* Self-signed P-256 certificate, "CN=lcb test trust anchor" */
static const unsigned char TEST_DER_CERT[] = {
    0x30, 0x82, 0x01, 0x96, 0x30, 0x82, 0x01, 0x3d, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x12,
    0x62, 0x47, 0x3f, 0x30, 0x7b, 0x3f, 0x32, 0xe5, 0xda, 0xe3, 0xec, 0xe7, 0x1f, 0xdd, 0x08, 0xc6,
    0x69, 0x25, 0x89, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x20, 0x31, 0x1e, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x15, 0x6c, 0x63, 0x62, 0x20,
    0x74, 0x65, 0x73, 0x74, 0x20, 0x74, 0x72, 0x75, 0x73, 0x74, 0x20, 0x61, 0x6e, 0x63, 0x68, 0x6f,
    0x72, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x30, 0x30, 0x38, 0x30, 0x36, 0x30, 0x34, 0x35,
    0x36, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x30, 0x39, 0x31, 0x34, 0x30, 0x36, 0x30, 0x34,
    0x35, 0x36, 0x5a, 0x30, 0x20, 0x31, 0x1e, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x15,
    0x6c, 0x63, 0x62, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x74, 0x72, 0x75, 0x73, 0x74, 0x20, 0x61,
    0x6e, 0x63, 0x68, 0x6f, 0x72, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    0x87, 0xb2, 0xf5, 0xa7, 0x37, 0x7d, 0xf5, 0x86, 0x8b, 0x9e, 0xe0, 0xf8, 0xcd, 0x68, 0xbc, 0x69,
    0xf8, 0xf2, 0xb6, 0x4c, 0xdc, 0xd4, 0x64, 0x96, 0x1e, 0x18, 0x81, 0xb4, 0xf8, 0x6b, 0x30, 0xe2,
    0x18, 0x7e, 0x0d, 0x0d, 0x53, 0xb2, 0xa2, 0x9a, 0x3f, 0xec, 0x76, 0xb8, 0xec, 0xcc, 0xab, 0xc9,
    0x8b, 0xe1, 0xca, 0xd4, 0x94, 0x5c, 0x07, 0xb3, 0xe0, 0x31, 0x9d, 0x66, 0x84, 0x60, 0x3b, 0xa9,
    0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xdf,
    0x8b, 0x93, 0xb4, 0x1e, 0x3b, 0x3d, 0x2c, 0xf3, 0x18, 0xfb, 0xce, 0x04, 0x7c, 0xcf, 0x69, 0xfd,
    0xbe, 0x28, 0xcd, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14,
    0xdf, 0x8b, 0x93, 0xb4, 0x1e, 0x3b, 0x3d, 0x2c, 0xf3, 0x18, 0xfb, 0xce, 0x04, 0x7c, 0xcf, 0x69,
    0xfd, 0xbe, 0x28, 0xcd, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05,
    0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
    0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x0d, 0xd4, 0x19, 0x5a, 0xce, 0xf7, 0x07, 0x47,
    0x9a, 0xc2, 0x9f, 0xf1, 0x4d, 0x0a, 0xdb, 0xb9, 0xbc, 0xcb, 0x0d, 0x45, 0xdc, 0x2d, 0xeb, 0x1c,
    0x76, 0x1f, 0xc2, 0xde, 0x7a, 0x22, 0x2e, 0x34, 0x02, 0x20, 0x2c, 0xa9, 0x16, 0xb1, 0x5b, 0xfa,
    0x8a, 0x9d, 0xbf, 0x53, 0x05, 0x84, 0x69, 0xa2, 0xf8, 0x3b, 0xa5, 0x90, 0x45, 0x70, 0x0f, 0xe7,
    0xf6, 0x4b, 0x10, 0xb3, 0x88, 0xec, 0x2e, 0xad, 0x00, 0xdb
};

class SslTrustTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        settings = lcb_settings_new();
        lcb_STATUS rc = LCB_SUCCESS;
        sctx = lcbio_ssl_new(nullptr, nullptr, nullptr, nullptr, 0, 0, &rc, settings);
        ASSERT_NE(nullptr, sctx) << lcb_strerror_short(rc);
        ERR_clear_error();
    }

    void TearDown() override
    {
        if (sctx != nullptr) {
            lcbio_ssl_free(sctx);
        }
        lcb_settings_unref(settings);
    }

    lcb_settings *settings{nullptr};
    lcbio_pSSLCTX sctx{nullptr};
};

TEST_F(SslTrustTest, AddsDerCertificate)
{
    EXPECT_EQ(1, lcbio_ssl_add_der_cert(sctx, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
}

TEST_F(SslTrustTest, DuplicateLeavesErrorQueueClean)
{
    ASSERT_EQ(1, lcbio_ssl_add_der_cert(sctx, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
    lcbio_ssl_add_der_cert(sctx, TEST_DER_CERT, sizeof(TEST_DER_CERT));
    EXPECT_EQ(0UL, ERR_peek_error());
}

TEST_F(SslTrustTest, RejectsMalformedDer)
{
    static const unsigned char garbage[] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
    EXPECT_EQ(0, lcbio_ssl_add_der_cert(sctx, garbage, sizeof(garbage)));
    EXPECT_EQ(0UL, ERR_peek_error());
}

TEST_F(SslTrustTest, RejectsInvalidArguments)
{
    EXPECT_EQ(0, lcbio_ssl_add_der_cert(nullptr, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
    EXPECT_EQ(0, lcbio_ssl_add_der_cert(sctx, nullptr, 10));
    EXPECT_EQ(0, lcbio_ssl_add_der_cert(sctx, TEST_DER_CERT, 0));
}

TEST_F(SslTrustTest, AddsDisallowedCertificate)
{
    EXPECT_EQ(1, lcbio_ssl_add_disallowed_der_cert(sctx, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
    EXPECT_EQ(1, lcbio_ssl_add_disallowed_der_cert(sctx, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
    EXPECT_EQ(0UL, ERR_peek_error());
}

TEST_F(SslTrustTest, DisallowedIsNotAddedAsTrusted)
{
    ASSERT_EQ(1, lcbio_ssl_add_disallowed_der_cert(sctx, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
    EXPECT_EQ(0, lcbio_ssl_add_der_cert(sctx, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
    EXPECT_EQ(0UL, ERR_peek_error());
}

TEST_F(SslTrustTest, RejectsInvalidDisallowed)
{
    static const unsigned char garbage[] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
    EXPECT_EQ(0, lcbio_ssl_add_disallowed_der_cert(nullptr, TEST_DER_CERT, sizeof(TEST_DER_CERT)));
    EXPECT_EQ(0, lcbio_ssl_add_disallowed_der_cert(sctx, nullptr, 10));
    EXPECT_EQ(0, lcbio_ssl_add_disallowed_der_cert(sctx, garbage, sizeof(garbage)));
    EXPECT_EQ(0UL, ERR_peek_error());
}

/* Verifies TEST_DER_CERT against itself, optionally requiring @p host. */
static int verify_test_cert(const char *host)
{
    const unsigned char *p = TEST_DER_CERT;
    X509 *cert = d2i_X509(nullptr, &p, sizeof(TEST_DER_CERT));
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE_add_cert(store, cert);
    X509_STORE_CTX_init(ctx, store, cert, nullptr);
    if (host != nullptr) {
        EXPECT_EQ(1, lcbio_ssl_set_expected_host(X509_STORE_CTX_get0_param(ctx), host));
    }
    X509_verify_cert(ctx);
    int err = X509_STORE_CTX_get_error(ctx);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(cert);
    ERR_clear_error();
    return err;
}

TEST(SslHostTest, AcceptsWithoutExpectedHost)
{
    EXPECT_EQ(X509_V_OK, verify_test_cert(nullptr));
}

TEST(SslHostTest, RejectsHostnameMismatch)
{
    EXPECT_EQ(X509_V_ERR_HOSTNAME_MISMATCH, verify_test_cert("db.example.com"));
}

TEST(SslHostTest, RejectsIpAddressMismatch)
{
    EXPECT_EQ(X509_V_ERR_IP_ADDRESS_MISMATCH, verify_test_cert("10.0.0.1"));
    EXPECT_EQ(X509_V_ERR_IP_ADDRESS_MISMATCH, verify_test_cert("::1"));
}

TEST(SslHostTest, RejectsInvalidArguments)
{
    X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();
    EXPECT_EQ(0, lcbio_ssl_set_expected_host(nullptr, "db.example.com"));
    EXPECT_EQ(0, lcbio_ssl_set_expected_host(param, nullptr));
    EXPECT_EQ(0, lcbio_ssl_set_expected_host(param, ""));
    X509_VERIFY_PARAM_free(param);
}

class SslServerNameTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        ctx = SSL_CTX_new(TLS_client_method());
        ASSERT_NE(nullptr, ctx);
        ssl = SSL_new(ctx);
        ASSERT_NE(nullptr, ssl);
        ERR_clear_error();
    }

    void TearDown() override
    {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        ERR_clear_error();
    }

    const char *server_name() const
    {
        return SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    }

    SSL_CTX *ctx{nullptr};
    SSL *ssl{nullptr};
};

TEST_F(SslServerNameTest, SendsHostName)
{
    EXPECT_EQ(nullptr, server_name());
    ASSERT_EQ(1, lcbio_ssl_set_server_name(ssl, "db.example.com"));
    EXPECT_STREQ("db.example.com", server_name());
    EXPECT_EQ(0UL, ERR_peek_error());
}

TEST_F(SslServerNameTest, DropsTrailingDot)
{
    ASSERT_EQ(1, lcbio_ssl_set_server_name(ssl, "db.example.com."));
    EXPECT_STREQ("db.example.com", server_name());
    EXPECT_EQ(0UL, ERR_peek_error());
}

TEST_F(SslServerNameTest, LeavesOutIpLiterals)
{
    EXPECT_EQ(1, lcbio_ssl_set_server_name(ssl, "10.0.0.1"));
    EXPECT_EQ(1, lcbio_ssl_set_server_name(ssl, "10.0.0.1."));
    EXPECT_EQ(1, lcbio_ssl_set_server_name(ssl, "::1"));
    EXPECT_EQ(nullptr, server_name());
    EXPECT_EQ(0UL, ERR_peek_error());
}

TEST_F(SslServerNameTest, RejectsInvalidArguments)
{
    EXPECT_EQ(0, lcbio_ssl_set_server_name(nullptr, "db.example.com"));
    EXPECT_EQ(0, lcbio_ssl_set_server_name(ssl, nullptr));
    EXPECT_EQ(0, lcbio_ssl_set_server_name(ssl, ""));
    EXPECT_EQ(0, lcbio_ssl_set_server_name(ssl, "."));
    EXPECT_EQ(0, lcbio_ssl_set_server_name(ssl, std::string(256, 'a').c_str()));
    EXPECT_EQ(nullptr, server_name());
    EXPECT_EQ(0UL, ERR_peek_error());
}

#endif /* LCB_NO_SSL */
