/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "ani_common.h"
#include <unordered_map>

namespace {
enum ResultCode {
    SUCCESS = 0,
    INVALID_PARAMS = 401,
    NOT_SUPPORT = 801,
    ERR_OUT_OF_MEMORY = 19020001,
    ERR_RUNTIME_ERROR = 19020002,
    ERR_PARAMETER_CHECK_FAILED = 19020003,
    ERR_CRYPTO_OPERATION = 19030001,
    ERR_CERT_SIGNATURE_FAILURE = 19030002,
    ERR_CERT_NOT_YET_VALID = 19030003,
    ERR_CERT_HAS_EXPIRED = 19030004,
    ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY = 19030005,
    ERR_KEYUSAGE_NO_CERTSIGN = 19030006,
    ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE = 19030007,
    ERR_MAYBE_WRONG_PASSWORD = 19030008,
    ERR_CERT_UNTRUSTED = 19030009,
    ERR_CERT_HAS_REVOKED = 19030010,
    ERR_CERT_UNKNOWN_CRITICAL_EXTENSION = 19030011,
    ERR_CERT_HOST_NAME_MISMATCH = 19030012,
    ERR_CERT_EMAIL_MISMATCH = 19030013,
    ERR_CERT_KEY_USAGE_MISMATCH = 19030014,
    ERR_CRL_NOT_FOUND = 19030015,
    ERR_CRL_NOT_YET_VALID = 19030016,
    ERR_CRL_HAS_EXPIRED = 19030017,
    ERR_CRL_SIGNATURE_FAILURE = 19030018,
    ERR_UNABLE_TO_GET_CRL_ISSUER = 19030019,
    ERR_OCSP_RESPONSE_NOT_FOUND = 19030020,
    ERR_OCSP_RESPONSE_INVALID = 19030021,
    ERR_OCSP_SIGNATURE_FAILURE = 19030022,
    ERR_OCSP_CERT_STATUS_UNKNOWN = 19030023,
    ERR_NETWORK_TIMEOUT = 19030024,
};

static const std::unordered_map<CfResult, int> RESULT_CODE = {
    { CF_SUCCESS, SUCCESS },
    { CF_INVALID_PARAMS, INVALID_PARAMS },
    { CF_NOT_SUPPORT, NOT_SUPPORT },
    { CF_ERR_MALLOC, ERR_OUT_OF_MEMORY },
    { CF_ERR_ANI, ERR_RUNTIME_ERROR },
    { CF_ERR_INTERNAL, ERR_RUNTIME_ERROR },
    { CF_ERR_PARAMETER_CHECK, ERR_PARAMETER_CHECK_FAILED },
    { CF_ERR_CRYPTO_OPERATION, ERR_CRYPTO_OPERATION },
    { CF_ERR_CERT_SIGNATURE_FAILURE, ERR_CERT_SIGNATURE_FAILURE },
    { CF_ERR_CERT_NOT_YET_VALID, ERR_CERT_NOT_YET_VALID },
    { CF_ERR_CERT_HAS_EXPIRED, ERR_CERT_HAS_EXPIRED },
    { CF_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY },
    { CF_ERR_KEYUSAGE_NO_CERTSIGN, ERR_KEYUSAGE_NO_CERTSIGN },
    { CF_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE, ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE },
    { CF_ERR_CERT_INVALID_PRIVATE_KEY, ERR_MAYBE_WRONG_PASSWORD },
    { CF_ERR_CERT_UNTRUSTED, ERR_CERT_UNTRUSTED },
    { CF_ERR_CERT_REVOKED, ERR_CERT_HAS_REVOKED },
    { CF_ERR_CERT_UNKNOWN_CRITICAL_EXTENSION, ERR_CERT_UNKNOWN_CRITICAL_EXTENSION },
    { CF_ERR_CERT_HOST_NAME_MISMATCH, ERR_CERT_HOST_NAME_MISMATCH },
    { CF_ERR_CERT_EMAIL_MISMATCH, ERR_CERT_EMAIL_MISMATCH },
    { CF_ERR_CERT_KEY_USAGE_MISMATCH, ERR_CERT_KEY_USAGE_MISMATCH },
    { CF_ERR_CRL_NOT_FOUND, ERR_CRL_NOT_FOUND },
    { CF_ERR_CRL_NOT_YET_VALID, ERR_CRL_NOT_YET_VALID },
    { CF_ERR_CRL_HAS_EXPIRED, ERR_CRL_HAS_EXPIRED },
    { CF_ERR_CRL_SIGNATURE_FAILURE, ERR_CRL_SIGNATURE_FAILURE },
    { CF_ERR_UNABLE_TO_GET_CRL_ISSUER, ERR_UNABLE_TO_GET_CRL_ISSUER },
    { CF_ERR_OCSP_RESPONSE_NOT_FOUND, ERR_OCSP_RESPONSE_NOT_FOUND },
    { CF_ERR_OCSP_RESPONSE_INVALID, ERR_OCSP_RESPONSE_INVALID },
    { CF_ERR_OCSP_SIGNATURE_FAILURE, ERR_OCSP_SIGNATURE_FAILURE },
    { CF_ERR_OCSP_CERT_STATUS_UNKNOWN, ERR_OCSP_CERT_STATUS_UNKNOWN },
    { CF_ERR_NETWORK_TIMEOUT, ERR_NETWORK_TIMEOUT },
};
} // namespace

namespace ANI::CertFramework {
// template specialization for ArrayU8ToDataBlob
template
void ArrayU8ToDataBlob<array<uint8_t>>(const array<uint8_t> &arr, CfBlob &blob);
template
void ArrayU8ToDataBlob<array_view<uint8_t>>(const array_view<uint8_t> &arr, CfBlob &blob);

// template specialization for ArrayU8ToBigInteger
template
bool ArrayU8ToBigInteger<array<uint8_t>>(const array<uint8_t> &arr, CfBlob &bigint, bool isReverse);
template
bool ArrayU8ToBigInteger<array_view<uint8_t>>(const array_view<uint8_t> &arr, CfBlob &bigint, bool isReverse);

int ConvertResultCode(CfResult res)
{
    if (RESULT_CODE.count(res) > 0) {
        return RESULT_CODE.at(res);
    }
    return ERR_RUNTIME_ERROR;
}

template<typename T>
void ArrayU8ToDataBlob(const T &arr, CfBlob &blob)
{
    blob.data = arr.empty() ? nullptr : arr.data();
    blob.size = arr.size();
}

void DataBlobToArrayU8(const CfBlob &blob, array<uint8_t> &arr)
{
    arr = array<uint8_t>(move_data_t{}, blob.data, blob.size);
}

template<typename T>
bool ArrayU8ToBigInteger(const T &arr, CfBlob &bigint, bool isReverse /* = false */)
{
    if (arr.empty() || (arr.size() > UINT32_MAX)) {
        return false;
    }
    uint8_t sign = arr.back() >> (sizeof(uint8_t) * 8 - 1);
    if (sign != 0) { // not support negative of big integer
        return false;
    }
    uint8_t *data = static_cast<uint8_t *>(CfMalloc(static_cast<uint32_t>(arr.size()), 0));
    if (data == nullptr) {
        return false;
    }
    if (memcpy_s(data, arr.size(), arr.data(), arr.size()) != EOK) {
        CF_FREE_PTR(data);
        return false;
    }
    bigint.data = data;
    bigint.size = static_cast<uint32_t>(arr.size());
    if (bigint.size > 1 && bigint.data[bigint.size - 1] == 0) { // remove the sign bit of big integer
        bigint.size--;
    }
    if (isReverse) { // reverse bigint data for serial number
        std::reverse(bigint.data, bigint.data + bigint.size);
    }
    return true;
}

void BigIntegerToArrayU8(const CfBlob &bigint, array<uint8_t> &arr, bool isReverse /* = false */)
{
    arr = array<uint8_t>(bigint.size + 1, 0);
    std::copy(bigint.data, bigint.data + bigint.size, arr.data());
    if (isReverse) { // reverse bigint data for serial number
        std::reverse(arr.begin(), arr.begin() + bigint.size);
    }
    // 0x00 is the sign bit of big integer, it's always a positive number in this implementation
    arr[bigint.size] = 0x00;
}

bool ArrayU8ToCrlNumber(const array<uint8_t> &arr, CfBlob &crlNum)
{
    CfBlob bigint = {};
    if (!ArrayU8ToBigInteger(arr, bigint)) {
        return false;
    }
    size_t size = ((bigint.size + 7) / 8) * 8; // the crl number is aligned to 8 bytes
    uint8_t *data = static_cast<uint8_t *>(CfMalloc(size, 0));
    if (data == nullptr) {
        CfBlobDataFree(&bigint);
        return false;
    }
    (void)memcpy_s(data, size, bigint.data, bigint.size); // size >= bigint.size
    CfBlobDataFree(&bigint);
    crlNum.data = data;
    crlNum.size = size;
    return true;
}

void StringToDataBlob(const string &str, CfBlob &blob)
{
    blob.data = str.empty() ? nullptr : reinterpret_cast<uint8_t *>(const_cast<char *>(str.c_str()));
    blob.size = str.empty() ? 0 : str.size() + 1;
}

string DataBlobToString(const CfBlob &blob)
{
    uint32_t size = blob.data[blob.size - 1] == '\0' ? blob.size - 1 : blob.size;
    return string(reinterpret_cast<char *>(blob.data), size);
}

void CfArrayToDataArray(const CfArray &cfArr, DataArray &dataArr)
{
    dataArr = { array<array<uint8_t>>::make(cfArr.count, {}) };
    for (uint32_t i = 0; i < cfArr.count; i++) {
        DataBlobToArrayU8(cfArr.data[i], dataArr.data[i]);
    }
}

void DataBlobToEncodingBlob(const CfBlob &blob, CfEncodingBlob &encodingBlob,
    CfEncodingFormat encodingFormat /* = CF_FORMAT_DER */)
{
    encodingBlob.data = blob.data;
    encodingBlob.len = blob.size;
    encodingBlob.encodingFormat = encodingFormat;
}

bool StringCopyToBlob(const string &str, CfBlob **blob)
{
    if (str.empty()) {
        return false;
    }
    *blob = static_cast<CfBlob *>(CfMalloc(sizeof(CfBlob), 0));
    if (*blob == nullptr) {
        return false;
    }
    (*blob)->data = static_cast<uint8_t *>(CfMalloc(str.size() + 1, 0));
    if ((*blob)->data == nullptr) {
        CF_FREE_PTR(*blob);
        return false;
    }
    (void)memcpy_s((*blob)->data, str.size() + 1, str.c_str(), str.size() + 1);
    (*blob)->size = str.size() + 1;
    return true;
}

bool ArrayU8CopyToBlob(const array<uint8_t> &arr, CfBlob **blob)
{
    if (arr.empty()) {
        return false;
    }
    *blob = static_cast<CfBlob *>(CfMalloc(sizeof(CfBlob), 0));
    if (*blob == nullptr) {
        return false;
    }
    (*blob)->data = static_cast<uint8_t *>(CfMalloc(arr.size(), 0));
    if ((*blob)->data == nullptr) {
        CF_FREE_PTR(*blob);
        return false;
    }
    (void)memcpy_s((*blob)->data, arr.size(), arr.data(), arr.size());
    (*blob)->size = arr.size();
    return true;
}
} // namespace ANI::CertFramework
