/*
 * Copyright (c) 2025-2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef HM_ATTESTATION_CERT_VERIFY_H
#define HM_ATTESTATION_CERT_VERIFY_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "cf_result.h"
#include "hm_attestation_cert_ext_type.h"

typedef struct HmAttestationInfo HmAttestationInfo;

typedef struct HcfAttestCertVerifyParam HcfAttestCertVerifyParam;

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Create the certificate verify param.
 *
 * @param [out] param The certificate verify param.
 * @return The result code.
 */
CfResult HcfAttestCreateVerifyParam(HcfAttestCertVerifyParam **param);

/*
 * Set the certificate verify param.
 *
 * @param [in] param The certificate verify param.
 * @param [in] checkTime Whether to check the certificate validity.
 * @return The result code.
 */
CfResult HcfAttestSetVerifyParamCheckTime(HcfAttestCertVerifyParam *param, bool checkTime);

/*
 * Set the root ca certificate.
 *
 * @param [in] param The certificate verify param.
 * @param [in] rootCa The trusted CA certificate.
 * @return The result code.
 */
CfResult HcfAttestSetVerifyParamRootCa(HcfAttestCertVerifyParam *param, const CfEncodingBlob *rootCa);

/*
 * Set the trusted CA certificate file path. The file is PEM encoded and may contain multiple certificates.
 *
 * @param [in] param The certificate verify param.
 * @param [in] caFilePath The path of the trusted CA certificate file.
 * @return The result code.
 */
CfResult HcfAttestSetVerifyParamTrustCaFile(HcfAttestCertVerifyParam *param, const char *caFilePath);

/*
 * Set the trusted SN infos used to check the subject of the sub CA certificate.
 *
 * The subject is matched as follows:
 * - Only the pointer is stored, the caller keeps ownership of snInfos and certSnInfos, and both must
 *   stay valid until HcfAttestFreeVerifyParam is called. certSnInfos must not be NULL when num is
 *   greater than 0. Passing num == 0 disables the sub CA subject check.
 * - The sub CA certificate is accepted when its subject matches any one of the certSnInfos entries. If
 *   none of the entries matches, HcfAttestCertVerify returns CF_ERR_PARAMETER_CHECK.
 * - cn is mandatory and must not be NULL. It is matched as a prefix: the check passes when the sub CA
 *   CN starts with cn, so a trailing version suffix such as " 1" is allowed. An empty cn matches any
 *   CN, callers must pass a non-empty pattern.
 * - o, ou and c are optional. NULL means the attribute is not checked, otherwise the attribute must be
 *   equal to the given value.
 * - All comparisons are case sensitive.
 *
 * @param [in] param The certificate verify param.
 * @param [in] snInfos The trusted SN infos.
 * @return The result code.
 */
CfResult HcfAttestSetVerifyParamSnInfos(HcfAttestCertVerifyParam *param, const HmAttestationSnInfo *snInfos);

/*
 * Free the certificate verify param.
 *
 * @param [in] param The certificate verify param.
 */
void HcfAttestFreeVerifyParam(HcfAttestCertVerifyParam *param);

/*
 * Verify the certificate and return the attestation info.
 *
 * @param [in] encodingBlob The certificate encoding blob. Support PEM and DER encoding, specified by encodingFormat.
 * @param [in] param The certificate verify param, cannot be NULL. If NULL, CF_NULL_POINTER will be returned.
 * The trust anchor must be set via HcfAttestSetVerifyParamRootCa or HcfAttestSetVerifyParamTrustCaFile,
 * otherwise CF_ERR_PARAMETER_CHECK will be returned. No built-in CA is provided.
 * @param [out] info The attestation info.
 * @return The result code.
 */
CfResult HcfAttestCertVerify(const CfEncodingBlob *encodingBlob, const HcfAttestCertVerifyParam *param,
    HmAttestationInfo **info);

/*
 * Parse the certificate extension.
 *
 * @param [in] info The attestation info.
 * @return The result code.
 */
CfResult HcfAttestCertParseExtension(HmAttestationInfo *info);

/*
 * Check the certificate is bounded with the UDID.
 *
 * @param [in] info The attestation info.
 * @return The result code.
 */
CfResult HcfAttestCheckBoundedWithUdId(HmAttestationInfo *info);

/*
 * Check the certificate is bounded with the SOCID.
 *
 * @param [in] info The attestation info.
 * @return The result code.
 */
CfResult HcfAttestCheckBoundedWithSocid(HmAttestationInfo *info);

/*
 * Get the certificate extension.
 *
 * @param [in] info The attestation info.
 * @param [in] type The certificate extension type.
 * @param [out] ext The certificate extension. The information in ext is read-only and can be accessed before calling
 * the HcfAttestInfoFree function to release the info.
 * @return The result code. If the extension is not found, the result code is CF_ERR_EXTENSION_NOT_EXIST.
 */
CfResult HcfAttestGetCertExtension(HmAttestationInfo *info, HmAttestationCertExtType type, HmAttestationCertExt *ext);

/*
 * Free the attestation info.
 *
 * @param [in] info The attestation info.
 */
void HcfAttestInfoFree(HmAttestationInfo *info);

#ifdef __cplusplus
}
#endif

#endif // HM_ATTESTATION_CERT_VERIFY_H