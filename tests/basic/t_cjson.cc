/* -*- Mode: C++; tab-width: 4; c-basic-offset: 4; indent-tabs-mode: nil -*- */
/*
 *     Copyright 2026-Present Couchbase, Inc.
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
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "contrib/cJSON/cJSON.h"

// Parses a copy of the input in a heap buffer sized exactly to it, so that with
// ASan or a guard-page allocator a read past the terminator faults rather than
// landing in slack. A plain build only checks that bad input is rejected.
static cJSON *parse_exact(const std::string &s)
{
    std::vector<char> buf(s.begin(), s.end());
    buf.push_back('\0');
    return cJSON_Parse(buf.data());
}

class CJSON : public ::testing::Test
{
};

TEST_F(CJSON, testParsesValidDocument)
{
    cJSON *root = parse_exact("{\"rev\": 9223372036854775807, \"name\": \"a\\\"b\\u00e9\\n\", \"l\": [1, 2.5]}");
    ASSERT_NE(nullptr, root);
    cJSON *rev = cJSON_GetObjectItem(root, "rev");
    ASSERT_NE(nullptr, rev);
    EXPECT_EQ(INT64_MAX, rev->valueint);
    cJSON *name = cJSON_GetObjectItem(root, "name");
    ASSERT_NE(nullptr, name);
    EXPECT_STREQ("a\"b\xc3\xa9\n", name->valuestring);
    cJSON *l = cJSON_GetObjectItem(root, "l");
    ASSERT_NE(nullptr, l);
    EXPECT_EQ(2, cJSON_GetArraySize(l));
    EXPECT_DOUBLE_EQ(2.5, cJSON_GetArrayItem(l, 1)->valuedouble);
    cJSON_Delete(root);
}

TEST_F(CJSON, testRejectsMalformedStrings)
{
    const char *bad[] = {
        "\"abc\\",           // trailing backslash (CVE-2019-11834)
        "{\"k\\",            // trailing backslash in a key
        "\"\\u\"",           // \u with no digits (CVE-2019-11835)
        "\"\\u12\"",         // \u with too few digits
        "\"\\u12",           // \u truncated at end of input
        "\"abc",             // unterminated
        "\"a\\\x01\"",       // escaped control character
        "\"\\u0000x\"",      // \u0000 would truncate the string
        "{\"a\\u0000b\":1}", // ... or a key
    };
    for (const char *s : bad) {
        cJSON *root = parse_exact(s);
        EXPECT_EQ(nullptr, root) << s;
        cJSON_Delete(root);
    }
}

TEST_F(CJSON, testNumberAtEndOfInput)
{
    cJSON *root = parse_exact("1.");
    ASSERT_NE(nullptr, root);
    EXPECT_EQ(1, root->valueint);
    cJSON_Delete(root);

    root = parse_exact("1e999999999999");
    ASSERT_NE(nullptr, root);
    EXPECT_EQ(INT64_MAX, root->valueint);
    cJSON_Delete(root);

    root = parse_exact("-9223372036854775808");
    ASSERT_NE(nullptr, root);
    EXPECT_EQ(INT64_MIN, root->valueint);
    cJSON_Delete(root);

    // Beyond UINT64_MAX the integer saturates (UINT64_MAX reads as -1 in the
    // int64 valueint) instead of wrapping; a negative one saturates at INT64_MIN
    for (const std::string &s : {std::string("18446744073709551615"), std::string("18446744073709551616"),
                                 std::string("99999999999999999999"), "1" + std::string(40, '0')}) {
        root = parse_exact(s);
        ASSERT_NE(nullptr, root) << s;
        EXPECT_EQ(-1, root->valueint) << s;
        cJSON_Delete(root);
    }
    root = parse_exact("-9223372036854775809");
    ASSERT_NE(nullptr, root);
    EXPECT_EQ(INT64_MIN, root->valueint);
    cJSON_Delete(root);
    root = parse_exact("-" + std::string(30, '9'));
    ASSERT_NE(nullptr, root);
    EXPECT_EQ(INT64_MIN, root->valueint);
    cJSON_Delete(root);

    // Both make the computed value 0 * inf, which is NaN
    root = parse_exact("0e999");
    ASSERT_NE(nullptr, root);
    EXPECT_EQ(0, root->valueint);
    cJSON_Delete(root);

    root = parse_exact("1" + std::string(400, '0') + "e-400");
    ASSERT_NE(nullptr, root);
    EXPECT_EQ(0, root->valueint);
    cJSON_Delete(root);
}

TEST_F(CJSON, testNestingLimit)
{
    std::string ok = std::string(1000, '[') + std::string(1000, ']');
    cJSON *root = parse_exact(ok);
    EXPECT_NE(nullptr, root);
    cJSON_Delete(root);

    std::string deep = std::string(1001, '[') + std::string(1001, ']');
    root = parse_exact(deep);
    EXPECT_EQ(nullptr, root);
    cJSON_Delete(root);

    std::string hostile(1000000, '[');
    root = parse_exact(hostile);
    EXPECT_EQ(nullptr, root);
    cJSON_Delete(root);
}
