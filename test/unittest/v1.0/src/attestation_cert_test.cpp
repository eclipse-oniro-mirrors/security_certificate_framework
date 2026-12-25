
/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <string>
#include <cstdio>
#include <vector>
#include <gtest/gtest.h>
#include <openssl/pem.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include "securec.h"
#include "cf_memory.h"
#include "hm_attestation_cert_verify.h"
#include "attestation_cert_ext_legacy.h"
#include "attestation_cert_ext.h"
#include "attestation_cert_verify.h"
#include "attestation_common.h"
#include "cf_mock.h"

using namespace std;
using namespace testing::ext;
using namespace CFMock;
using ::testing::Return;
using ::testing::_;
using ::testing::Mock;
using ::testing::InSequence;

namespace {
class CfAttestationTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void CfAttestationTest::SetUpTestCase(void)
{
}

void CfAttestationTest::TearDownTestCase(void)
{
}

void CfAttestationTest::SetUp()
{
}

void CfAttestationTest::TearDown()
{
}

const char *EC_ROOT_CA = "-----BEGIN CERTIFICATE-----\n"
"MIIB2TCCAX+gAwIBAgIFAt/cGLEwCgYIKoZIzj0EAwIwQzEPMA0GA1UECgwGVEVT\n"
"VCBYMTAwLgYDVQQDDCdURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBSb290\n"
"IENBIDEwHhcNMjUwNjA3MDkzMTE5WhcNNDUwNDAzMDkzMTE5WjBDMQ8wDQYDVQQK\n"
"DAZURVNUIFgxMDAuBgNVBAMMJ1RFU1QgWCBFQ0MgRGV2aWNlIEF0dGVzdGF0aW9u\n"
"IFJvb3QgQ0EgMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNIRo0npO5bdiWHm\n"
"5+Gfe90YWh+8RmGlPI4VnP2gDJamPlZfKSokvcPX72IIZZen0KYoU92jlPoLy4mo\n"
"vCoFFYCjYDBeMB0GA1UdDgQWBBT8QJ0aBENv/QK9b9yA+whHSj9AJDAfBgNVHSME\n"
"GDAWgBT8QJ0aBENv/QK9b9yA+whHSj9AJDAPBgNVHRMBAf8EBTADAQH/MAsGA1Ud\n"
"DwQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA/AuETYSOLM4MXvZYv14QimHv8slQ\n"
"RRCItMDzYbUO6hQCIH8k97AK+7bFipGLJIjd8hY4oG7iWlGgUtwU9Kx6ne7q\n"
"-----END CERTIFICATE-----";

const char *BAD_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIIB2TCCAX+gAwIBAgIFAt/cGLEwCgYIKoZIzj0EAwIwQzEPMA0GA1UECgwGVEVT\n"
"VCBYMTAwLgYDVQQDDCdURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBSb290\n"
"IENBIDEwHhcNMjUwNjA3MDkzMTE5WhcNNDUwNDAzMDkzMTE5WjBDMQ8wDQYDVQQK\n"
"DAZURVNUIFgxMDAuBgNVBAMMJ1RFU1QgWCBFQ0MgRGV2aWNlIEF0dGVzdGF0aW9u\n"
"IFJvb3QgQ0EgMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNIRo0npO5bdiWHm\n"
"5+Gfe90YWh+8RmGlPI4VnP2gDJamPlZfKSokvcPX72IIZZen0KYoU92jlPoLy4mo\n"
"vCoFFYCjYDBeMB0GA1UdDgQWBBT8QJ0aBENv/QK9b9yA+whHSj9AJDAfBgNVHSME\n"
"GDAWgBT8QJ0aBENv/QK9b9yA+whHSj9AJDAPBgNVHRMBAf8EBTADAQH/MAsGA1Ud\n"
"DwQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA/AuETYSOLM4MXvZYv14QimHv8slQ\n"
"RRCItMDzYbUO6hQCIH8k97AK+7bFipGLJIjd8hY4oG7iWlGgUtwU9Kx6ne7q\n";

const char *EC_APP_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIIBrDCCAVGgAwIBAgIFBTPn/LEwCgYIKoZIzj0EAwIwTTEPMA0GA1UECgwGVEVT\n"
"VCBYMS0wKwYDVQQDDCRURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBERVZJ\n"
"Q0UxCzAJBgNVBAYTAkNOMB4XDTI1MDYwNzA5MzExOVoXDTQ1MDQwMzA5MzExOVow\n"
"ETEPMA0GA1UECwwGZnV0dXJlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQTyG\n"
"YoRJ4XYWEIi0aQYn5dPTkXlA7pc5TBuK5/9BBlrjiuxz571TDXR9fazshKW9Z95O\n"
"d+zh1MvVoPDIMp2kjaNaMFgwCQYDVR0TBAIwADALBgNVHQ8EBAMCBeAwHQYDVR0O\n"
"BBYEFL/oq2cWVndUXzTFzScpHiX1qn/FMB8GA1UdIwQYMBaAFFaxkHCk+M2NY+6n\n"
"gTqmGhCWPFq5MAoGCCqGSM49BAMCA0kAMEYCIQC/+lDbY/ZjvZE9q4ZcaoTaY56D\n"
"md7dYhvERA8S3lVjbQIhAJkNkVQd/cQFNDSSDep1OpGAxHRFi0fBB5gRF4wo2fHx\n"
"-----END CERTIFICATE-----";

const char *EC_DEVICE_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIIB7DCCAZGgAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwSzEPMA0GA1UECgwGVEVT\n"
"VCBYMSswKQYDVQQDDCJURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBDQSAx\n"
"MQswCQYDVQQGEwJDTjAeFw0yNTA2MDcwOTMxMTlaFw00NTA0MDMwOTMxMTlaME0x\n"
"DzANBgNVBAoMBlRFU1QgWDEtMCsGA1UEAwwkVEVTVCBYIEVDQyBEZXZpY2UgQXR0\n"
"ZXN0YXRpb24gREVWSUNFMQswCQYDVQQGEwJDTjBZMBMGByqGSM49AgEGCCqGSM49\n"
"AwEHA0IABP5NtT48Y7hI8goGFfSmtZMuANRYgG1eB2qnalZOb5kGpABpnqdDaKvo\n"
"Fv+k6xkjOJ5a8REuN4rDnVtpkg9ObE2jYDBeMB0GA1UdDgQWBBRWsZBwpPjNjWPu\n"
"p4E6phoQljxauTAfBgNVHSMEGDAWgBQtzg7qzZ2yDH1ZUzGgPTSJoMUBLjAPBgNV\n"
"HRMBAf8EBTADAQH/MAsGA1UdDwQEAwIBBjAKBggqhkjOPQQDAgNJADBGAiEAmmX4\n"
"N55vDsPijPbE6Q2I7enHQWevRnJzfzJCoK5lzFQCIQD6dIN1XV9rMh0dTXtPQVmO\n"
"QD1SSlQCb2fuy+oQgyDD2Q==\n"
"-----END CERTIFICATE-----";

const char *EC_SUB_CA_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIIB4jCCAYegAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwQzEPMA0GA1UECgwGVEVT\n"
"VCBYMTAwLgYDVQQDDCdURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBSb290\n"
"IENBIDEwHhcNMjUwNjA3MDkzMTE5WhcNNDUwNDAzMDkzMTE5WjBLMQ8wDQYDVQQK\n"
"DAZURVNUIFgxKzApBgNVBAMMIlRFU1QgWCBFQ0MgRGV2aWNlIEF0dGVzdGF0aW9u\n"
"IENBIDExCzAJBgNVBAYTAkNOMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsqsm\n"
"SmDeZ12OsC+/6+b7z2w7ga9IOqdB4JohzWMtrIsrFSpPMwtI7XeMwr3+4I7l/KGM\n"
"bYxVaekO0D0su64EBaNgMF4wHQYDVR0OBBYEFC3ODurNnbIMfVlTMaA9NImgxQEu\n"
"MB8GA1UdIwQYMBaAFPxAnRoEQ2/9Ar1v3ID7CEdKP0AkMA8GA1UdEwEB/wQFMAMB\n"
"Af8wCwYDVR0PBAQDAgEGMAoGCCqGSM49BAMCA0kAMEYCIQDybyPn3hcuCQ50CVHb\n"
"IpwSJlzGmwltoKkh0TyYDvA9LQIhAI4wq85zQ/M2Z1yrrx+yYttySw+9dxQ/wW3P\n"
"OHJr6vQk\n"
"-----END CERTIFICATE-----";

const char *RSA_ROOT_CA = "-----BEGIN CERTIFICATE-----\n"
"MIIDZTCCAk2gAwIBAgIFAt/cGLEwDQYJKoZIhvcNAQELBQAwQzEPMA0GA1UECgwG\n"
"VEVTVCBYMTAwLgYDVQQDDCdURVNUIFggUlNBIERldmljZSBBdHRlc3RhdGlvbiBS\n"
"b290IENBIDEwHhcNMjUwNjA3MDcwOTI5WhcNNDUwNDAzMDcwOTI5WjBDMQ8wDQYD\n"
"VQQKDAZURVNUIFgxMDAuBgNVBAMMJ1RFU1QgWCBSU0EgRGV2aWNlIEF0dGVzdGF0\n"
"aW9uIFJvb3QgQ0EgMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM4m\n"
"Io2yEXYN8ltRBdiEjxhYy8Z6xZIQZfBwC0hUmio2PQXAlPzwv4OCuBFgi1hcvZL9\n"
"PsbvIYG2APKVc31ktiMpPJmSWkxTu/SKA1cbc5APEFx+PTJhVZ5F3I3rwRwGQybt\n"
"NrxvE946Q7eauna9jkyURJtuN2bnxGtON0rcrdW10tLN2DBnLMxJYlTw5gMIzfWQ\n"
"02CYr5D3DPcovyaF8661N/JEGHgQih3H6attna7Gw663YQiWy2tpXiS2BFZU1PYl\n"
"C9iHbqACZ5cLIIHg4X9Y0Zhqun9O0lprJHJZua3DW8yRqlyhstWPpFtGBKtKLe6J\n"
"adsesMuTpP5M87EN7VcCAwEAAaNgMF4wHQYDVR0OBBYEFBbEAVsSD7EoOcDfCqMI\n"
"snoSmjc3MB8GA1UdIwQYMBaAFBbEAVsSD7EoOcDfCqMIsnoSmjc3MA8GA1UdEwEB\n"
"/wQFMAMBAf8wCwYDVR0PBAQDAgEGMA0GCSqGSIb3DQEBCwUAA4IBAQBPCOxCd7in\n"
"UCXOjX0/06t+baBCeU9RN3cz3ArI6R73LoJlBXMhEc7xzzXMKzVN3uZEBTRDInNU\n"
"XIE730Y07QrIL5Q5Jqc8bb2W2xWksvBbV+x6uh/zw0kRnOnJwCxgpaXCCQ8Pfukn\n"
"rb7rOu5+A4QBZwu2IvSN7swxYoIgRD81XOMpyIsNAbuI7w6lvpWuXeG/gyeVwQ9P\n"
"TPgxcZRMrTa/9bJr1aWYJPjOw4QkarHx5IVRhZR57k2mZ9cOVlFEV0KInQyF1LrU\n"
"9yIAFV0nHSp0zt8dBdtxmNiWEZTBh2f4BrZ5Lz41GSoD8OJi9u12ySxgaAH43LPN\n"
"UBoMYLvARABk\n"
"-----END CERTIFICATE-----";

const char *RSA_APP_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIIDOzCCAiOgAwIBAgIFBTPn/LEwDQYJKoZIhvcNAQELBQAwTTEPMA0GA1UECgwG\n"
"VEVTVCBYMS0wKwYDVQQDDCRURVNUIFggUlNBIERldmljZSBBdHRlc3RhdGlvbiBE\n"
"RVZJQ0UxCzAJBgNVBAYTAkNOMB4XDTI1MDYwNzA3MDkzMFoXDTQ1MDQwMzA3MDkz\n"
"MFowFTETMBEGA1UECwwKcnNhIGZ1dHVyZTCCASIwDQYJKoZIhvcNAQEBBQADggEP\n"
"ADCCAQoCggEBAJ10aK/cLN4sIYJoL9ObdSxez0brLJSnpJvht1nu9pYbQJ3KZtAz\n"
"OQ8D3QoILUsUI+SSM3bJMGLtwzZqSVKpU6ciVlAnLkogLdAsKCK2TFB4l3Uqa2MD\n"
"NUXqT6ezTRg5DjSJ/SGSRU0uIRZaFYBPrWe5b926FdEwmP3aqHOyrJToQOdwNwmw\n"
"N8G2tY3V5CPl6uwbqBrPhrPXsM8kcD3AnrefM7KGv0hR4Rwra4udIzPpxVzytH2x\n"
"qzxA5rLufbl/NWLLO8QM5tAwrbYv4zCIjzKPgEI9Pb8Gx/qo65xHrOR33tRHz87r\n"
"ZhWltG788FXAZyKmDHeXu8onthwscqoIO40CAwEAAaNaMFgwCQYDVR0TBAIwADAL\n"
"BgNVHQ8EBAMCBeAwHQYDVR0OBBYEFNCx8F06FN4a8+duXFRi2l/xHIU4MB8GA1Ud\n"
"IwQYMBaAFA2CvxOKeGVoIPLLySJOpnlqUlgfMA0GCSqGSIb3DQEBCwUAA4IBAQBy\n"
"km7QLiqz6icijns0vu6h3ycxPVfjMFfTOF+nnQA7DVtaSqFswF+Ee6oS3WEzK50p\n"
"J7/MVWqIEY+u/3/pdmxbh/fc/+VfFGkSG8MXin2fzEgUFuG7pgVpP8bYIW1NWyN8\n"
"4DqOycKECE1BfGz67Z6kY3yZFdep9573klqfM8BLGzYPJOlrdLZcxKHvD7evomQk\n"
"+iGtFZJl1/hBX9/Sqs7irbn4qNtsux2lTJMdt72goDeQA3nHWaErL3yJWG8hfTMh\n"
"hf9D5XZdxs6FD1W2WYiME5ssU7QKjLb3iCNwJH/0sdIJphW6ngSzMKNSBdsNZ0aV\n"
"RMXkP7i3EkHhitvL2Kj7\n"
"-----END CERTIFICATE-----";

const char *RSA_DEVICE_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIIDdzCCAl+gAwIBAgIFAt/cGLIwDQYJKoZIhvcNAQELBQAwSzEPMA0GA1UECgwG\n"
"VEVTVCBYMSswKQYDVQQDDCJURVNUIFggUlNBIERldmljZSBBdHRlc3RhdGlvbiBD\n"
"QSAxMQswCQYDVQQGEwJDTjAeFw0yNTA2MDcwNzA5MzBaFw00NTA0MDMwNzA5MzBa\n"
"ME0xDzANBgNVBAoMBlRFU1QgWDEtMCsGA1UEAwwkVEVTVCBYIFJTQSBEZXZpY2Ug\n"
"QXR0ZXN0YXRpb24gREVWSUNFMQswCQYDVQQGEwJDTjCCASIwDQYJKoZIhvcNAQEB\n"
"BQADggEPADCCAQoCggEBANOsuN3tcgiaGFZmwNzBMfMZi67ZFxY1I5D75Qajwrmt\n"
"yAo5R/NMPucVMrvckd1IsDHN7UQcPIvmJ7ldGPOlS6SEzLpStK8umhwzFtPm7D60\n"
"Z8pvAmdlkVzL2zjgMHFpBHfxHv+8jQmsjp97NpKHDka4PMJyzde66GlnttHKcgl0\n"
"BTF8oCJaIxFjdkQJo9ysDGGPzdf2kup7Wtw2hx85pW+1pkdTds4T26ana9lAUyZ7\n"
"TU7wwTYhVRA66q3glsUe00VS42oVHEdMLQ7/OttcPYykdxXnB8S0UpMRm8+lv5AK\n"
"RV8oZNLEiLhoGlYuhedrER9PJzwa9fDAgMRoAoqpS/8CAwEAAaNgMF4wHQYDVR0O\n"
"BBYEFA2CvxOKeGVoIPLLySJOpnlqUlgfMB8GA1UdIwQYMBaAFHHvU7ekzs8s7dmC\n"
"kxSnj0xYpwJCMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgEGMA0GCSqGSIb3\n"
"DQEBCwUAA4IBAQBATEYG/J99XumDMNNpacz/HGSAvR9iu9yb0lRZEMvZKPd56Z/U\n"
"fPxBZPiXIDJLvK36skkhLLaHL4Op6dWYIC2Jp8SjfrsfIpyylxwkEh0Gtbs/+NFt\n"
"53E4QtcNilFDQ17wcuKv0UVQCG3DlgzaS9jdyrQ2C4/zwOnC/vQD5tUvXJUFaQel\n"
"PbQth4+amxl1pHQA7XSBKHvL9hWalRJEUOsKnwAAGwcZgmWQyyqDv9eosab68Kvw\n"
"PaNXdE5awQRtlfNj4xTfXqkNye9q4QuxqjEB4gW5UKv9OTld1kWM7rgRAKOSNPvX\n"
"OQGMH1BpjHLmYtZgrqhuZ/4zZgj0Zpq99dzo\n"
"-----END CERTIFICATE-----";

const char *RSA_SUB_CA_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIIDbTCCAlWgAwIBAgIFAt/cGLIwDQYJKoZIhvcNAQELBQAwQzEPMA0GA1UECgwG\n"
"VEVTVCBYMTAwLgYDVQQDDCdURVNUIFggUlNBIERldmljZSBBdHRlc3RhdGlvbiBS\n"
"b290IENBIDEwHhcNMjUwNjA3MDcwOTMwWhcNNDUwNDAzMDcwOTMwWjBLMQ8wDQYD\n"
"VQQKDAZURVNUIFgxKzApBgNVBAMMIlRFU1QgWCBSU0EgRGV2aWNlIEF0dGVzdGF0\n"
"aW9uIENBIDExCzAJBgNVBAYTAkNOMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB\n"
"CgKCAQEAlr25YgexwMxxZ8qNL2+kIbkE5Hb1uXJvIGkSw5T3jz8ux4atgJY7uX7X\n"
"eiXOmSf7FQZJBHwB8YZRXUyXuDqr1rCPa+OFN+Nq4i0xr68oIfaCxNPF758Nd5m2\n"
"fWR62bNha3s14NlP2XGAcX0xxiVRYYDu/Onqp3L+JfwM5a+JMED8TMfha7YBqRV0\n"
"1uVPPKokuClLS8qbKZW5KCTkC64UX3hhBsAZW6LFESIn710mWje9iqQgOyxnj7QE\n"
"DIvhtGwITNCk9QHN6u8ZZILJpLzlr7Fw/2viPw7tBJvtIvXQ9TqXdYZZLCrpCW3m\n"
"CnjWku/XNQcafoN52LmS8RN8zeLPwQIDAQABo2AwXjAdBgNVHQ4EFgQUce9Tt6TO\n"
"zyzt2YKTFKePTFinAkIwHwYDVR0jBBgwFoAUFsQBWxIPsSg5wN8KowiyehKaNzcw\n"
"DwYDVR0TAQH/BAUwAwEB/zALBgNVHQ8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEB\n"
"AEVAKVjptSLKIE4CNl8BleRRi+1lQz0d3PZljrGpUs5fZoNuCxQHys4wsb8lOeBI\n"
"OOEQlv4aKov2Rvc98CMtGq5h16J3X4JqRgFVrdlAO1TzIVz2/L0AhuEw+nY5R5la\n"
"8i8qZowlqEJ/QpmDqHOkrt7MpsTR0+79hBuXzTUkhClqy/WTH/k4T0v233Anf7gm\n"
"MLlS2b7TWAgNSOdqKrVz8BCIuSOUoH4X5PKCQOUISI7tepVm+krNjYTnUAa7SEJ6\n"
"ZcQs3ZUk5dH1XneYDU5ST/py/pwYGx3+wlmWkkebVkl4BwdAlSe7ijQlkiFkg+8S\n"
"fvSxx0+k1nQrvNGuu91+le4=\n"
"-----END CERTIFICATE-----";

string g_cn1 = "TEST X ECC Device Attestation CA";
string g_o = "TEST X";
string g_c = "CN";
string g_cn2 = "TEST X RSA Device Attestation CA";

string g_ou9 = "ou9";
string g_o9 = "o9";
string g_c9 = "CX";

const static CertSnInfo SUB_CA_SUBJECT_INFO[] = {
    {const_cast<char *>(g_cn1.c_str()), const_cast<char *>(g_ou9.c_str()), const_cast<char *>(g_o9.c_str()),
        const_cast<char *>(g_c9.c_str())},
    {const_cast<char *>(g_cn1.c_str()), const_cast<char *>(g_o.c_str()), const_cast<char *>(g_o9.c_str()),
        const_cast<char *>(g_c9.c_str())},
    {const_cast<char *>(g_cn1.c_str()), const_cast<char *>(g_o.c_str()), const_cast<char *>(g_c.c_str()),
        const_cast<char *>(g_c9.c_str())},
    {const_cast<char *>(g_cn1.c_str()), nullptr, const_cast<char *>(g_o.c_str()), const_cast<char *>(g_c.c_str())},
    {const_cast<char *>(g_cn2.c_str()), nullptr, const_cast<char *>(g_o.c_str()), const_cast<char *>(g_c.c_str())},
};

#define SUB_CA_SUBJECT_INFO_LEN 5

string g_cn3 = "XXXX";
const static CertSnInfo SUB_CA_SUBJECT_INFO_ERROR[] = {
    {const_cast<char *>(g_cn3.c_str()), nullptr, nullptr, nullptr},
};

void BaseTest(HcfAttestCertVerifyParam *param, char *certs)
{
    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(certs);
    data.len = strlen(certs);
    HmAttestationInfo *info = nullptr;
    CfResult ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestCertParseExtension(info);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestCheckBoundedWithUdId(info);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);

    ret = HcfAttestCheckBoundedWithSocid(info);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);

    HmAttestationCertExt ext = { 0 };
    ret = HcfAttestGetCertExtension(info, DEVICE_ACTIVATION_DEVICE_ID1, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = HcfAttestGetCertExtension(info, ATTESTATION_ENC_PADDING, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = HcfAttestGetCertExtension(info, ATTESTATION_CERT_EXT_TYPE_MAX, &ext);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    ret = HcfAttestGetCertExtension(info, LEGACY_VERSION, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = HcfAttestGetCertExtension(info, KM_TAG_TYPE_MAX, &ext);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);
    HcfAttestInfoFree(info);
}

static int CreateCertChain(const char *certs[], int num, char **chain)
{
    int i = 0;
    size_t len = 0;
    for (i = 0; i < num; i++) {
        len += strlen(certs[i]);
    }

    len += num;
    char *out = reinterpret_cast<char *>(CfMalloc(len + 1, 0));
    if (out == nullptr) {
        return -1;
    }

    for (i = 0; i < num; i++) {
        if (memcpy_s(out + strlen(out), len - strlen(out), certs[i], strlen(certs[i])) != EOK) {
            CfFree(out);
            return -1;
        }
        void *src = reinterpret_cast<void *>(const_cast<char *>("\n"));
        if (memcpy_s(out + strlen(out), len - strlen(out), src, 1) != EOK) {
            CfFree(out);
            return -1;
        }
    }
    *chain = out;
    return 0;
}

/**
 * @tc.name: CfAttestationTest001
 * @tc.desc: attestation cert verify and parse
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest001, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = HcfAttestSetVerifyParamCheckTime(param, true);
    ASSERT_EQ(ret, CF_SUCCESS);
    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationSnInfo snInfos = { 0 };
    snInfos.certSnInfos = const_cast<CertSnInfo *>(&SUB_CA_SUBJECT_INFO[0]);
    snInfos.num = SUB_CA_SUBJECT_INFO_LEN;
    ret = HcfAttestSetVerifyParamSnInfos(param, &snInfos);
    ASSERT_EQ(ret, CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);
    BaseTest(param, chain);
    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest002
 * @tc.desc: attestation cert verify and parse
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest002, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = HcfAttestSetVerifyParamCheckTime(param, false);
    ASSERT_EQ(ret, CF_SUCCESS);
    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(RSA_ROOT_CA));
    rootCa.len = strlen(RSA_ROOT_CA);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationSnInfo snInfos = { 0 };
    snInfos.certSnInfos = const_cast<CertSnInfo *>(&SUB_CA_SUBJECT_INFO[0]);
    snInfos.num = SUB_CA_SUBJECT_INFO_LEN;
    ret = HcfAttestSetVerifyParamSnInfos(param, &snInfos);
    ASSERT_EQ(ret, CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {RSA_APP_CERT, RSA_DEVICE_CERT, RSA_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);
    BaseTest(param, chain);
    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest003
 * @tc.desc: attestation cert verify sn failed
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest003, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationSnInfo snInfos = { 0 };
    snInfos.certSnInfos = const_cast<CertSnInfo *>(&SUB_CA_SUBJECT_INFO_ERROR[0]);
    snInfos.num = 1;
    ret = HcfAttestSetVerifyParamSnInfos(param, &snInfos);
    ASSERT_EQ(ret, CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);
    CfEncodingBlob certsChain = {0};
    certsChain.encodingFormat = CF_FORMAT_PEM;
    certsChain.data = reinterpret_cast<uint8_t *>(chain);
    certsChain.len = strlen(chain);
    HmAttestationInfo *info = nullptr;
    ret= HcfAttestCertVerify(&certsChain, param, &info);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest004
 * @tc.desc: attestation cert verify failed without trust anchor
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest004, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationSnInfo snInfos = { 0 };
    snInfos.certSnInfos = const_cast<CertSnInfo *>(&SUB_CA_SUBJECT_INFO[0]);
    snInfos.num = SUB_CA_SUBJECT_INFO_LEN;
    ret = HcfAttestSetVerifyParamSnInfos(param, &snInfos);
    ASSERT_EQ(ret, CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);
    CfEncodingBlob certsChain = {0};
    certsChain.encodingFormat = CF_FORMAT_PEM;
    certsChain.data = reinterpret_cast<uint8_t *>(chain);
    certsChain.len = strlen(chain);
    HmAttestationInfo *info = nullptr;
    ret= HcfAttestCertVerify(&certsChain, param, &info);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest005
 * @tc.desc: attestation cert verify failed
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest005, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationSnInfo snInfos = { 0 };
    snInfos.certSnInfos = const_cast<CertSnInfo *>(&SUB_CA_SUBJECT_INFO[0]);
    snInfos.num = SUB_CA_SUBJECT_INFO_LEN;
    ret = HcfAttestSetVerifyParamSnInfos(param, &snInfos);
    ASSERT_EQ(ret, CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_SUB_CA_CERT, EC_DEVICE_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);
    CfEncodingBlob certsChain = {0};
    certsChain.encodingFormat = CF_FORMAT_PEM;
    certsChain.data = reinterpret_cast<uint8_t *>(chain);
    certsChain.len = strlen(chain);
    HmAttestationInfo *info = nullptr;
    ret= HcfAttestCertVerify(&certsChain, param, &info);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest006
 * @tc.desc: nullptr param
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest006, TestSize.Level0)
{
    CfResult ret = HcfAttestCreateVerifyParam(nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = HcfAttestSetVerifyParamRootCa(nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = HcfAttestSetVerifyParamSnInfos(nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = HcfAttestSetVerifyParamTrustCaFile(nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret= HcfAttestCertVerify(nullptr, nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    HcfAttestFreeVerifyParam(nullptr);

    ret = HcfAttestCertParseExtension(nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = HcfAttestCheckBoundedWithUdId(nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = HcfAttestCheckBoundedWithSocid(nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = GetHmKeyDescription(nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    FreeHmKeyDescription(nullptr);

    ret = GetKeyDescriptionExt(nullptr, KM_TAG_ATTESTATION_ID_UDID, nullptr);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);

    ret = GetHmAttestationRecord(nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);
    ret = GetDeviceCertSecureLevel(nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);
    ret = GetDeviceActivationCertExt(nullptr, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = GetDeviceSecureLevel(nullptr, nullptr, nullptr);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);

    ret = GetAttestCertExt(nullptr, KM_TAG_ATTESTATION_ID_SOCID, nullptr);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);

    FreeHmAttestationRecord(nullptr);
    FreeAttestationDevSecLevel(nullptr);
    FreeDeviveActiveCertExt(nullptr);

    bool res = CmpObjOid(nullptr, nullptr, 0);
    ASSERT_EQ(res, false);

    ret = FindCertExt(nullptr, nullptr, 0, nullptr);
    ASSERT_EQ(ret, CF_NULL_POINTER);

    ret = GetOctectOrUtf8Data(nullptr, nullptr);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
}

/**
 * @tc.name: CfAttestationTest007
 * @tc.desc: FindCertExt test
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest007, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(RSA_APP_CERT, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    const uint8_t oid[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x01};
    X509_EXTENSION *extension = nullptr;
    CfResult ret = FindCertExt(cert, oid, sizeof(oid) / sizeof(uint8_t), &extension);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);

    const uint8_t keyUsageOid[] = {0x55, 0x1D, 0x0F};
    ret = FindCertExt(cert, keyUsageOid, sizeof(keyUsageOid) / sizeof(uint8_t), &extension);
    ASSERT_EQ(ret, CF_SUCCESS);
    X509_free(cert);
}

const char *EC_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIICqTCCAk+gAwIBAgIBATAKBggqhkjOPQQDAjBvMQswCQYDVQ\n"
"QGEwJDTjEPMA0GA1UECgwGSHVhd2VpMRMwEQYDVQQLDApIdWF3\n"
"ZWkgQ0JHMTowOAYDVQQDDDFIVUFXRUlfRFVNTVlfY2UyMzkxMT\n"
"AtYmE3Yy00MTgzLWEyMWItMWQzZmVlMWJmODAxMB4XDTI0MDcz\n"
"MDA4MDU0OFoXDTM0MDczMDA4MDU0OFowLDEqMCgGA1UEAxMhRG\n"
"V2aWNlIENlcnRpZmljYXRlIE1hbmFnZW1lbnQgS2V5MFkwEwYH\n"
"KoZIzj0CAQYIKoZIzj0DAQcDQgAE/dEvnvemtQcef2qD2vrzPc\n"
"5mg1cLZtr/sJ2+Yl7TqYwXfKxy7kmttZEcVO86EbN7VqYnp3BO\n"
"KiRtxjQvvWF+mKOCAR0wggEZMAsGA1UdDwQEAwIHgDAIBgNVHR\n"
"8EAQAwgf8GDCsGAQQBj1sCgngBAwSB7jCB6wIBADA0AgEABg0r\n"
"BgEEAY9bAoJ4AgEEBCAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFh\n"
"cYGRobHB0eHzAcAgEDBg4rBgEEAY9bAoJ4AgIECgwHSURfVURJ\n"
"RDAdAgEDBg4rBgEEAY9bAoJ4AgIECQwISURfU09DSUQwHAIBAw\n"
"YOKwYBBAGPWwKCeAICBAEMB0lEX0lNRUkwHgIBAwYOKwYBBAGP\n"
"WwKCeAICBAMMCUlEX1NFUklBTDA1AgEDBg4rBgEEAY9bAoJ4Ag\n"
"ICCQQgbm5sYGE1NjAICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8w\n"
"CgYIKoZIzj0EAwIDSAAwRQIgflpGB+qDfK+0/sas+nFXzV4RS3\n"
"np+XpdrUQoDRqjQQACIQC6aPfMdND3VP3n/3BYDjatM0ZI9ms2\n"
"UHiE7qDAqjDGRw==\n"
"-----END CERTIFICATE-----";

const char *RSA_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIID8zCCA5egAwIBAgIBATAMBggqhkjOPQQDAgUAMC8xGTAXBgNVBAUTEDY5N2Jj\n"
"NjRiNmNkNGMwMWUxEjAQBgNVBAwMCVN0cm9uZ0JveDAeFw03MDAxMDEwMDAwMDBa\n"
"Fw0yODA1MjMyMzU5NTlaMB8xHTAbBgNVBAMMFEFuZHJvaWQgS2V5c3RvcmUgS2V5\n"
"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAECstYocmJbek7v23h3GMNnK7dU3fC\n"
"UstHmvOWiV63ueF0duOMAn44jo/yzPT7UKoaAy8Q4KMEUUTAtPI/8M6YzKOCArAw\n"
"ggKsMA4GA1UdDwEB/wQEAwIHgDCCApgGCisGAQQB1nkCAREEggKIMIIChAIBAwoB\n"
"AgIBBAoBAgQDYWJjBAAwggHNv4U9CAIGAWt5u/FKv4VFggG7BIIBtzCCAbMxggGL\n"
"MAwEB2FuZHJvaWQCAR0wGQQUY29tLmFuZHJvaWQua2V5Y2hhaW4CAR0wGQQUY29t\n"
"LmFuZHJvaWQuc2V0dGluZ3MCAR0wGQQUY29tLnF0aS5kaWFnc2VydmljZXMCAR0w\n"
"GgQVY29tLmFuZHJvaWQuZHluc3lzdGVtAgEdMB0EGGNvbS5hbmRyb2lkLmlucHV0\n"
"ZGV2aWNlcwIBHTAfBBpjb20uYW5kcm9pZC5sb2NhbHRyYW5zcG9ydAIBHTAfBBpj\n"
"b20uYW5kcm9pZC5sb2NhdGlvbi5mdXNlZAIBHTAfBBpjb20uYW5kcm9pZC5zZXJ2\n"
"ZXIudGVsZWNvbQIBHTAgBBtjb20uYW5kcm9pZC53YWxscGFwZXJiYWNrdXACAR0w\n"
"IQQcY29tLmdvb2dsZS5TU1Jlc3RhcnREZXRlY3RvcgIBHTAiBB1jb20uZ29vZ2xl\n"
"LmFuZHJvaWQuaGlkZGVubWVudQIBATAjBB5jb20uYW5kcm9pZC5wcm92aWRlcnMu\n"
"c2V0dGluZ3MCAR0xIgQgMBqjywgRNFAcRfFCKrxmwkIk/V3tX9yPF+aXF2/YZqow\n"
"gZ2hCDEGAgECAgEDogMCAQOjBAICAQClBTEDAgEEv4N3AgUAv4U+AwIBAL+FQEww\n"
"SgQgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAQAKAQIEIHKNsSdP\n"
"HxzxVx3kOAsEilVKxKOA529TVQg1KQhKk3gBv4VBAwIBAL+FQgUCAwMUs7+FTgYC\n"
"BAE0FfG/hU8GAgQBNBXsMAwGCCqGSM49BAMCBQADSAAwRQIgKYHTtsFSBwKkCelW\n"
"n0/SlsYZSQm9MWafyTO+uFblMHMCIQCvw4IiiEajx6WqDPPAnZO4NyKAj5tElqdD\n"
"FPaMKikScg==\n"
"-----END CERTIFICATE-----";

static void TestGetAttestCertExt(AttestationRecord *record)
{
    CfResult ret;
    HmAttestationCertExt ext = {0};
    ret = GetAttestCertExt(record, ATTESTATION_KEY_PURPOSE, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_APP_ID_HAP_ID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_APP_ID_SA_ID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_APP_ID_UNIFIED_ID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_APP_ID_UNIFIED_ID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_CHALLENGE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_KEY_FLAG, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_DIGEST, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_ENC_PADDING, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_SIGN_TYPE, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_VERSION_INFO, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_PURPOSE, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_ID_PADDING_FLAG, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_NONCE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_IMEI, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_SERIAL, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_MEID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_MODEL, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_SOCID, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_UDID, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_VERSION, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
}

/**
 * @tc.name: CfAttestationTest008
 * @tc.desc: GetHmAttestationRecord ec test
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest008, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(EC_CERT, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    AttestationRecord *record = nullptr;
    CfResult ret = GetHmAttestationRecord(cert, &record);
    ASSERT_EQ(ret, CF_SUCCESS);
    TestGetAttestCertExt(record);
    FreeHmAttestationRecord(record);
    X509_free(cert);
}

static void TestGetKeyDescriptionBase(LegacyKeyDescription *record)
{
    CfResult ret;
    HmAttestationCertExt ext = {0};
    ret = GetKeyDescriptionExt(record, LEGACY_VERSION, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, LEGACY_SECURITY_LEVEL, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, LEGACY_KM_VERSION, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, LEGACY_KM_SECURITY_LEVEL, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, LEGACY_CHALLENGE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, LEGACY_UNIQUE_ID, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
}

static void TestGetHmKeyDescription(LegacyKeyDescription *record)
{
    CfResult ret;
    HmAttestationCertExt ext = {0};
    ret = GetKeyDescriptionExt(record, KM_TAG_PURPOSE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_ALGORITHM, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_KEY_SIZE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_KEY_DIGEST, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_KEY_PADDING, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_EC_CURVE, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_RSA_PUBLIC_EXPONENT, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_NO_AUTH_REQUIRED, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_USER_AUTH_TYPE, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_CREATION_DATETIME, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ORIGIN, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_OS_VERSION, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_OS_PATCH_LEVEL, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_BRAND, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_DEVICE, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_PRODUCT, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_SERIAL, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_IMEI, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_MEID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_MANUFACTURER, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_MODEL, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_SOCID, &ext); // integer
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);
    ret = GetKeyDescriptionExt(record, KM_TAG_ATTESTATION_ID_UDID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
}

/**
 * @tc.name: CfAttestationTest009
 * @tc.desc: GetHmAttestationRecord rsa test
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest009, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(RSA_CERT, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    LegacyKeyDescription *record = nullptr;
    CfResult ret = GetHmKeyDescription(cert, &record);
    ASSERT_EQ(ret, CF_SUCCESS);
    TestGetKeyDescriptionBase(record);
    TestGetHmKeyDescription(record);
    FreeHmKeyDescription(record);
    X509_free(cert);
}

/**
 * @tc.name: CfAttestationTest010
 * @tc.desc: Wrong number of certificates
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest010, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationInfo *info = nullptr;
    char *chain = nullptr;
    const char *certs[] = {RSA_APP_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);
    CfEncodingBlob certsChain = {0};
    certsChain.encodingFormat = CF_FORMAT_PEM;
    certsChain.data = reinterpret_cast<uint8_t *>(chain);
    certsChain.len = strlen(chain);
    ret = HcfAttestCertVerify(&certsChain, param, &info);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);
    CfFree(chain);

    chain = nullptr;
    const char *certs2[] = {RSA_APP_CERT, RSA_DEVICE_CERT, RSA_SUB_CA_CERT, RSA_SUB_CA_CERT, RSA_SUB_CA_CERT,
        RSA_SUB_CA_CERT};
    num = sizeof(certs2) / sizeof(certs2[0]);
    res = CreateCertChain(certs2, num, &chain);
    ASSERT_EQ(res, 0);
    certsChain.data = reinterpret_cast<uint8_t *>(chain);
    certsChain.len = strlen(chain);
    ret = HcfAttestCertVerify(&certsChain, param, &info);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);
    CfFree(chain);

    chain = nullptr;
    const char *certs3[] = {BAD_CERT};
    num = sizeof(certs3) / sizeof(certs3[0]);
    res = CreateCertChain(certs3, num, &chain);
    ASSERT_EQ(res, 0);
    certsChain.data = reinterpret_cast<uint8_t *>(chain);
    certsChain.len = strlen(chain);
    ret = HcfAttestCertVerify(&certsChain, param, &info);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);
    CfFree(chain);

    HcfAttestFreeVerifyParam(param);
}

/**
 * @tc.name: CfAttestationTest011
 * @tc.desc: no trust anchor provided, verify failed
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest011, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationInfo *info = nullptr;
    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT, EC_ROOT_CA};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);
    CfEncodingBlob certsChain = {0};
    certsChain.encodingFormat = CF_FORMAT_PEM;
    certsChain.data = reinterpret_cast<uint8_t *>(chain);
    certsChain.len = strlen(chain);
    ret = HcfAttestCertVerify(&certsChain, param, &info);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);
    CfFree(chain);

    HcfAttestFreeVerifyParam(param);
}

/**
 * @tc.name: CfAttestationTest012
 * @tc.desc: HcfAttestCertVerifyParam test
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest012, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_ERR_SHOULD_NOT_CALL);

    HmAttestationSnInfo snInfos = { 0 };
    snInfos.certSnInfos = const_cast<CertSnInfo *>(&SUB_CA_SUBJECT_INFO[0]);
    snInfos.num = SUB_CA_SUBJECT_INFO_LEN;
    ret = HcfAttestSetVerifyParamSnInfos(param, &snInfos);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = HcfAttestSetVerifyParamSnInfos(param, &snInfos);
    ASSERT_EQ(ret, CF_ERR_SHOULD_NOT_CALL);
    HcfAttestFreeVerifyParam(param);

    ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(BAD_CERT));
    rootCa.len = strlen(BAD_CERT);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);
    HcfAttestFreeVerifyParam(param);

    ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = HcfAttestSetVerifyParamTrustCaFile(param, "nonexistent_trust_ca.pem");
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);
    HcfAttestFreeVerifyParam(param);
}

static bool WriteCertFile(const char *path, const char *data)
{
    if (path == nullptr || data == nullptr) {
        return false;
    }
    FILE *fp = fopen(path, "w");
    if (fp == nullptr) {
        return false;
    }
    size_t len = strlen(data);
    size_t written = fwrite(data, 1, len, fp);
    int closeRet = fclose(fp);
    if (closeRet != 0) {
        return false;
    }
    return written == len;
}

/**
 * @tc.name: CfAttestationTest021
 * @tc.desc: AttestSetVerifyParamTrustCaFile set once succeeds, set twice returns CF_ERR_SHOULD_NOT_CALL
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest021, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_test.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, EC_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestSetVerifyParamTrustCaFile(param, caFilePath);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestSetVerifyParamTrustCaFile(param, caFilePath);
    ASSERT_EQ(ret, CF_ERR_SHOULD_NOT_CALL);

    HcfAttestFreeVerifyParam(param);
    remove(caFilePath);
}

#define DER_CHAIN_CERT_NUM_MAX 5

/*
 * Convert a single PEM certificate to DER bytes. The output buffer is allocated
 * by CfMalloc and must be freed by the caller with CfFree.
 */
static bool PemCertToDer(const char *pem, uint8_t **der, uint32_t *derLen)
{
    if (pem == nullptr || der == nullptr || derLen == nullptr) {
        return false;
    }
    BIO *bio = BIO_new_mem_buf(pem, -1);
    if (bio == nullptr) {
        return false;
    }
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (cert == nullptr) {
        return false;
    }
    unsigned char *tmp = nullptr;
    int len = i2d_X509(cert, &tmp);
    X509_free(cert);
    if (len <= 0) {
        OPENSSL_free(tmp);
        return false;
    }
    uint8_t *out = reinterpret_cast<uint8_t *>(CfMalloc(static_cast<uint32_t>(len), 0));
    if (out == nullptr) {
        OPENSSL_free(tmp);
        return false;
    }
    if (memcpy_s(out, static_cast<uint32_t>(len), tmp, static_cast<uint32_t>(len)) != EOK) {
        CfFree(out);
        OPENSSL_free(tmp);
        return false;
    }
    OPENSSL_free(tmp);
    *der = out;
    *derLen = static_cast<uint32_t>(len);
    return true;
}

/*
 * Build a DER certificate chain by concatenating the DER encoding of each PEM cert.
 * The output buffer is allocated by CfMalloc and must be freed by the caller with CfFree.
 */
static bool BuildDerChain(const char *const certs[], uint32_t num, uint8_t **out, uint32_t *outLen)
{
    if (certs == nullptr || out == nullptr || outLen == nullptr || num == 0 || num > DER_CHAIN_CERT_NUM_MAX) {
        return false;
    }
    uint8_t *ders[DER_CHAIN_CERT_NUM_MAX] = { nullptr };
    uint32_t lens[DER_CHAIN_CERT_NUM_MAX] = { 0 };
    uint32_t total = 0;
    for (uint32_t i = 0; i < num; i++) {
        if (!PemCertToDer(certs[i], &ders[i], &lens[i])) {
            for (uint32_t j = 0; j < i; j++) {
                CfFree(ders[j]);
            }
            return false;
        }
        total += lens[i];
    }

    uint8_t *buf = reinterpret_cast<uint8_t *>(CfMalloc(total, 0));
    if (buf == nullptr) {
        for (uint32_t j = 0; j < num; j++) {
            CfFree(ders[j]);
        }
        return false;
    }

    uint32_t offset = 0;
    for (uint32_t i = 0; i < num; i++) {
        if (memcpy_s(buf + offset, total - offset, ders[i], lens[i]) != EOK) {
            CfFree(buf);
            for (uint32_t j = 0; j < num; j++) {
                CfFree(ders[j]);
            }
            return false;
        }
        offset += lens[i];
        CfFree(ders[i]);
        ders[i] = nullptr;
    }
    *out = buf;
    *outLen = total;
    return true;
}

/**
 * @tc.name: CfAttestationTest022
 * @tc.desc: HcfAttestCertVerify verifies a DER encoded certificate chain successfully
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest022, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_SUCCESS);

    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    uint32_t num = sizeof(certs) / sizeof(certs[0]);
    uint8_t *chainDer = nullptr;
    uint32_t chainLen = 0;
    ASSERT_TRUE(BuildDerChain(certs, num, &chainDer, &chainLen));

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_DER;
    data.data = chainDer;
    data.len = chainLen;
    HmAttestationInfo *info = nullptr;
    ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);

    HcfAttestInfoFree(info);
    HcfAttestFreeVerifyParam(param);
    CfFree(chainDer);
}

const char *APP_CERT_HM = "-----BEGIN CERTIFICATE-----\n"
"MIIEHTCCA8KgAwIBAgIFBTPn/LEwCgYIKoZIzj0EAwIwTTEPMA0GA1UECgwGVEVT\n"
"VCBYMS0wKwYDVQQDDCRURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBERVZJ\n"
"Q0UxCzAJBgNVBAYTAkNOMB4XDTI1MDYxMTA5MTA0NloXDTQ1MDQwNzA5MTA0Nlow\n"
"ETEPMA0GA1UECwwGZnV0dXJlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGXqK\n"
"9yhyiPTpqUwlaQoRSv/+mhh2GIdTJItsJF88vVgUxqw4zjwFGLvjDAdK+fpqk1it\n"
"nXBqdUYBwdecU9c+k6OCAskwggLFMIICaQYMKwYBBAGPWwKCeAEDBIICVzCCAlMC\n"
"AQEwHwIBAQYNKwYBBAGPWwKCeAIBAQQLa2V5X3B1cnBvc2UwNAIBAQYNKwYBBAGP\n"
"WwKCeAIBAwQgMB4GDisGAQQBj1sCgngCAQMBBAxhcHBJRF9oYXBfaWQwHgIBAQYN\n"
"KwYBBAGPWwKCeAIBBAQKY2hhbmxsZW5nZTAcAgEBBg0rBgEEAY9bAoJ4AgEFBAhr\n"
"ZXlfZmxhZzAaAgEBBg0rBgEEAY9bAoJ4AgEIBAZkaWdlc3QwIAIBAQYNKwYBBAGP\n"
"WwKCeAIBCQQMc2lnbl9wYWRkaW5nMB8CAQEGDSsGAQQBj1sCgngCAQoEC2VuY19w\n"
"YWRkaW5nMB0CAQEGDSsGAQQBj1sCgngCAQsECXNpZ25fdHlwZTAhAgEBBg4rBgEE\n"
"AY9bAoJ4AgICBAQMdmVyc2lvbl9pbmZvMCYCAQEGDisGAQQBj1sCgngCAgIGBBFr\n"
"ZXlfbWFuYWdlcl90YV9pZDAWAgEBBg4rBgEEAY9bAoJ4AgICBwIBATAWAgEBBg4r\n"
"BgEEAY9bAoJ4AgICCAEBADAaAgEBBg4rBgEEAY9bAoJ4AgICCQQFbm9uY2UwGQIB\n"
"AQYOKwYBBAGPWwKCeAICBAEEBGltZWkwGQIBAQYOKwYBBAGPWwKCeAICBAIEBG1l\n"
"aWQwGwIBAQYOKwYBBAGPWwKCeAICBAMEBnNlcmlhbDAaAgEBBg4rBgEEAY9bAoJ4\n"
"AgIECAQFbW9kZWwwGgIBAQYOKwYBBAGPWwKCeAICBAkEBXNvY2lkMBkCAQEGDisG\n"
"AQQBj1sCgngCAgQKBAR1ZGlkMAkGA1UdEwQCMAAwCwYDVR0PBAQDAgXgMB0GA1Ud\n"
"DgQWBBStGuOfFobr5l3NyIFGEXKsB0sfdTAfBgNVHSMEGDAWgBQPv0aZM32Ue16i\n"
"rkp+/UWhP7v+lDAKBggqhkjOPQQDAgNJADBGAiEA1c4KtlsR8COuMWmQcE1kbcBq\n"
"m9Yql1BuARHL7As8eOACIQDVKR7mKXoRV6mWJHebFIka0FrOmUtxrMw6A7/R7M23\n"
"kA==\n"
"-----END CERTIFICATE-----";
const char *APP_CERT_HM_CA = "-----BEGIN CERTIFICATE-----\n"
"MIICYTCCAgigAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwSzEPMA0GA1UECgwGVEVT\n"
"VCBYMSswKQYDVQQDDCJURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBDQSAx\n"
"MQswCQYDVQQGEwJDTjAeFw0yNTA2MTEwOTEwNDZaFw00NTA0MDcwOTEwNDZaME0x\n"
"DzANBgNVBAoMBlRFU1QgWDEtMCsGA1UEAwwkVEVTVCBYIEVDQyBEZXZpY2UgQXR0\n"
"ZXN0YXRpb24gREVWSUNFMQswCQYDVQQGEwJDTjBZMBMGByqGSM49AgEGCCqGSM49\n"
"AwEHA0IABB9z62x5cIqCb0l2+94sF5puhw+h+JFXzK4xROIFKuBMF51uJ/Ru77uT\n"
"C/PgWbX+za0Lk0Qo7Ggy0Xs03flsBzOjgdYwgdMwWQYMKwYBBAGPWwKCeAEFBEkw\n"
"RwIBATAgAgEBBg0rBgEEAY9bAoJ4AQUBBAwxMjM0NTY3ODkwMDEwIAIBAQYNKwYB\n"
"BAGPWwKCeAEFAgQMMTIzNDU2Nzg5MDAyMBgGDCsGAQQBj1sCgngBAQQIMAYCAQEK\n"
"AQIwHQYDVR0OBBYEFA+/RpkzfZR7XqKuSn79RaE/u/6UMB8GA1UdIwQYMBaAFLaQ\n"
"Bh8fH+UmPI7qUZ1X8FxfFC0uMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgEG\n"
"MAoGCCqGSM49BAMCA0cAMEQCIBeoLU+c0bOq5sBTulvXB1ExhN4AuN/BY9rnPYO8\n"
"Czy5AiBVk30qH+UExeD9gbh+nRsWm+kJttJfnm1PuzxknA28xA==\n"
"-----END CERTIFICATE-----";
const char *APP_CERT_HM_CA_CA = "-----BEGIN CERTIFICATE-----\n"
"MIIB4TCCAYegAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwQzEPMA0GA1UECgwGVEVT\n"
"VCBYMTAwLgYDVQQDDCdURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBSb290\n"
"IENBIDEwHhcNMjUwNjExMDkxMDQ2WhcNNDUwNDA3MDkxMDQ2WjBLMQ8wDQYDVQQK\n"
"DAZURVNUIFgxKzApBgNVBAMMIlRFU1QgWCBFQ0MgRGV2aWNlIEF0dGVzdGF0aW9u\n"
"IENBIDExCzAJBgNVBAYTAkNOMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERn/d\n"
"cxxC3CnQXUWuyFQNjOSh+W3YJasPvYAWLEks8HbTZDIRkA026TLNZkCGaogr13PU\n"
"4AaQ136lqU3nh4aFkKNgMF4wHQYDVR0OBBYEFLaQBh8fH+UmPI7qUZ1X8FxfFC0u\n"
"MB8GA1UdIwQYMBaAFObuOKqjI4nQ0hBjLSXtAHqkq5nfMA8GA1UdEwEB/wQFMAMB\n"
"Af8wCwYDVR0PBAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQCMG1GEOthyP8c+8yRr\n"
"dbUGSzC1cFeUfqvZHbV03ryBtQIgBzx1Gd7SK4ytgvkGuHPViMaEstZKIFbZpJbT\n"
"hScQLm0=\n"
"-----END CERTIFICATE-----";
const char *APP_CERT_HM_CA_CA_CA = "-----BEGIN CERTIFICATE-----\n"
"MIIB2jCCAX+gAwIBAgIFAt/cGLEwCgYIKoZIzj0EAwIwQzEPMA0GA1UECgwGVEVT\n"
"VCBYMTAwLgYDVQQDDCdURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBSb290\n"
"IENBIDEwHhcNMjUwNjExMDkxMDQ2WhcNNDUwNDA3MDkxMDQ2WjBDMQ8wDQYDVQQK\n"
"DAZURVNUIFgxMDAuBgNVBAMMJ1RFU1QgWCBFQ0MgRGV2aWNlIEF0dGVzdGF0aW9u\n"
"IFJvb3QgQ0EgMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNM+ugXYvVwmi4nX\n"
"3Qg3C1wAa20fLAfWV3Grt6SdBBIpAZN3gBfsTW6K7jUibU89KcMCxTl/kFFp0e0V\n"
"3d9y+qSjYDBeMB0GA1UdDgQWBBTm7jiqoyOJ0NIQYy0l7QB6pKuZ3zAfBgNVHSME\n"
"GDAWgBTm7jiqoyOJ0NIQYy0l7QB6pKuZ3zAPBgNVHRMBAf8EBTADAQH/MAsGA1Ud\n"
"DwQEAwIBBjAKBggqhkjOPQQDAgNJADBGAiEA+2uLSqMByXRUht4TYniLJ49XHJ/o\n"
"HNDvXTx0p1G+hmwCIQDJdBYp2XCgzbBIvC6iFLSM2uvkAKlfjOudTV3Ym25OyA==\n"
"-----END CERTIFICATE-----";

/*
 * OH7.1 new format: APP_ID claim value is directly a HmApplicationIdType SEQUENCE,
 * no longer wrapped in an OCTET STRING. The signature of this certificate is intentionally
 * invalid (DER re-encoded by removing the wrapping), so it is only used for extension
 * parse tests, not for full chain verification.
 */
const char *APP_CERT_HM_NEW = "-----BEGIN CERTIFICATE-----\n"
"MIIEGzCCA8CgAwIBAgIFBTPn/LEwCgYIKoZIzj0EAwIwTTEPMA0GA1UECgwGVEVT\n"
"VCBYMS0wKwYDVQQDDCRURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBERVZJ\n"
"Q0UxCzAJBgNVBAYTAkNOMB4XDTI1MDYxMTA5MTA0NloXDTQ1MDQwNzA5MTA0Nlow\n"
"ETEPMA0GA1UECwwGZnV0dXJlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGXqK\n"
"9yhyiPTpqUwlaQoRSv/+mhh2GIdTJItsJF88vVgUxqw4zjwFGLvjDAdK+fpqk1it\n"
"nXBqdUYBwdecU9c+k6OCAscwggLDMIICZwYMKwYBBAGPWwKCeAEDBIICVTCCAlEC\n"
"AQEwHwIBAQYNKwYBBAGPWwKCeAIBAQQLa2V5X3B1cnBvc2UwMgIBAQYNKwYBBAGP\n"
"WwKCeAIBAzAeBg4rBgEEAY9bAoJ4AgEDAQQMYXBwSURfaGFwX2lkMB4CAQEGDSsG\n"
"AQQBj1sCgngCAQQECmNoYW5sbGVuZ2UwHAIBAQYNKwYBBAGPWwKCeAIBBQQIa2V5\n"
"X2ZsYWcwGgIBAQYNKwYBBAGPWwKCeAIBCAQGZGlnZXN0MCACAQEGDSsGAQQBj1sC\n"
"gngCAQkEDHNpZ25fcGFkZGluZzAfAgEBBg0rBgEEAY9bAoJ4AgEKBAtlbmNfcGFk\n"
"ZGluZzAdAgEBBg0rBgEEAY9bAoJ4AgELBAlzaWduX3R5cGUwIQIBAQYOKwYBBAGP\n"
"WwKCeAICAgQEDHZlcnNpb25faW5mbzAmAgEBBg4rBgEEAY9bAoJ4AgICBgQRa2V5\n"
"X21hbmFnZXJfdGFfaWQwFgIBAQYOKwYBBAGPWwKCeAICAgcCAQEwFgIBAQYOKwYB\n"
"BAGPWwKCeAICAggBAQAwGgIBAQYOKwYBBAGPWwKCeAICAgkEBW5vbmNlMBkCAQEG\n"
"DisGAQQBj1sCgngCAgQBBARpbWVpMBkCAQEGDisGAQQBj1sCgngCAgQCBARtZWlk\n"
"MBsCAQEGDisGAQQBj1sCgngCAgQDBAZzZXJpYWwwGgIBAQYOKwYBBAGPWwKCeAIC\n"
"BAgEBW1vZGVsMBoCAQEGDisGAQQBj1sCgngCAgQJBAVzb2NpZDAZAgEBBg4rBgEE\n"
"AY9bAoJ4AgIECgQEdWRpZDAJBgNVHRMEAjAAMAsGA1UdDwQEAwIF4DAdBgNVHQ4E\n"
"FgQUrRrjnxaG6+ZdzciBRhFyrAdLH3UwHwYDVR0jBBgwFoAUD79GmTN9lHteoq5K\n"
"fv1FoT+7/pQwCgYIKoZIzj0EAwIDSQAwRgIhANXOCrZbEfAjrjFpkHBNZG3AapvW\n"
"KpdQbgERy+wLPHjgAiEA1Ske5il6EVepliR3mxSJGtBazplLcazMOgO/0ezNt5A=\n"
"-----END CERTIFICATE-----";

/*
 * OH7.1 new format: APP_ID claim value is directly a HmApplicationIdType SEQUENCE,
 * but the inner content is not a valid HmApplicationIdType (a SEQUENCE wrapping an
 * OCTET STRING only). d2i_HmApplicationIdType fails, covering the invalid APP_ID
 * sequence branch in ParseAppId. Only used for extension parse tests.
 */
const char *APP_CERT_HM_NEW_INVALID_APPID = "-----BEGIN CERTIFICATE-----\n"
"MIIEGzCCA8CgAwIBAgIFBTPn/LEwCgYIKoZIzj0EAwIwTTEPMA0GA1UECgwGVEVT\n"
"VCBYMS0wKwYDVQQDDCRURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBERVZJ\n"
"Q0UxCzAJBgNVBAYTAkNOMB4XDTI1MDYwNzA5MzExOVoXDTQ1MDQwMzA5MzExOVow\n"
"ETEPMA0GA1UECwwGZnV0dXJlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGXqK\n"
"9yhyiPTpqUwlaQoRSv/+mhh2GIdTJItsJF88vVgUxqw4zjwFGLvjDAdK+fpqk1it\n"
"nXBqdUYBwdecU9c+k6OCAscwggLDMIICZwYMKwYBBAGPWwKCeAEDBIICVTCCAlEC\n"
"AQEwHwIBAQYNKwYBBAGPWwKCeAIBAQQLa2V5X3B1cnBvc2UwMgIBAQYNKwYBBAGP\n"
"WwKCeAIBAzAeBBwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMB4CAQEGDSsG\n"
"AQQBj1sCgngCAQQECmNoYWxsZW5nZTAcAgEBBg0rBgEEAY9bAoJ4AgEFBAhrZXlf\n"
"ZmxhZzAaAgEBBg0rBgEEAY9bAoJ4AgEIBAZkaWdlc3QwIAIBAQYNKwYBBAGPWwKC\n"
"eAIBCQQMc2lnbl9wYWRkaW5nMB8CAQEGDSsGAQQBj1sCgngCAQoEC2VuY19wYWRk\n"
"aW5nMB0CAQEGDSsGAQQBj1sCgngCAQsECXNpZ25fdHlwZTAhAgEBBg4rBgEEAY9b\n"
"AoJ4AgICBAQMdmVyc2lvbl9pbmZvMCYCAQEGDisGAQQBj1sCgngCAgIGBBFrZXlf\n"
"bWFuYWdlcl90YV9pZDAWAgEBBg4rBgEEAY9bAoJ4AgICAgcCAQEwFgIBAQYOKwYB\n"
"BAGPWwKCeAICAggBAQAwGgIBAQYOKwYBBAGPWwKCeAICAgkEBW5vbmNlMBkCAQEG\n"
"DisGAQQBj1sCgngCAgQBBARpbWVpMBkCAQEGDisGAQQBj1sCgngCAgQCBARtZWlk\n"
"MBsCAQEGDisGAQQBj1sCgngCAgQDBAZzZXJpYWwwGgIBAQYOKwYBBAGPWwKCeAIC\n"
"BAgEBW1vZGVsMBoCAQEGDisGAQQBj1sCgngCAgQKBAVzb2NpZDAZAgEBBg4rBgEE\n"
"AY9bAoJ4AgIECgQEdWRpZDAJBgNVHRMEAjAAMAsGA1UdDwQEAwIF4DAdBgNVHQ4E\n"
"FgQUrRrjnxaG6+ZdzciBRhFyrAdLH3UwHwYDVR0jBBgwFoAUD79GmTN9lHteoq5K\n"
"fv1FoT+7/pQwCgYIKoZIzj0EAwIDSQAwRgIhANXOCrZbEfAjrjFpkHBNZG3AapvW\n"
"KpdQbgERy+wLPHjgAiEA1Ske5il6EVepliR3mxSJGtBazplLcazMOgO/0ezNt5A=\n"
"-----END CERTIFICATE-----";

const char *NEW_DEVICE_CERT = "-----BEGIN CERTIFICATE-----\n"
"MIICazCCAhGgAwIBAgIUC3M3IQeYTXINr3O3K1TYVYbe3zUwCgYIKoZIzj0EAwIw\n"
"SzELMAkGA1UEBhMCQ04xDzANBgNVBAoMBlRFU1QgWDErMCkGA1UEAwwiVEVTVCBY\n"
"IEVDQyBEZXZpY2UgQXR0ZXN0YXRpb24gQ0EgMTAeFw0yNjExMTQwNzQ2MDlaFw00\n"
"NTA2MjcwNzQ2MDlaME0xCzAJBgNVBAYTAkNOMQ8wDQYDVQQKDAZURVNUIFgxLTAr\n"
"BgNVBAMMJFRFU1QgWCBFQ0MgRGV2aWNlIEF0dGVzdGF0aW9uIERFVklDRTBZMBMG\n"
"ByqGSM49AgEGCCqGSM49AwEHA0IABNbwj9ngPuhMANOdRCerQGPC4gSoHJHdiKXv\n"
"XcVBxvE3exEShittrUfAgAuCtg4PfFQVTN0E9q8WDc9gt3LmPW2jgdAwgc0wDwYD\n"
"VR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAqQwHQYDVR0OBBYEFAsQLnKdfJiK\n"
"oP19mqnaVgP4WrN6MB8GA1UdIwQYMBaAFHIpM1Ex09OK/LAAsjkl22a0jinDMBgG\n"
"DCsGAQQBj1sCgngBAQQIMAYCAQEKAQIwUAYMKwYBBAGPWwKCeAEFBEAwPjAdBg0r\n"
"BgEEAY9bAoJ4AQUBBAwxMjM0NTY3ODkwMDEwHQYNKwYBBAGPWwKCeAEFAgwMMTIz\n"
"NDU2Nzg5MDAyMAoGCCqGSM49BAMCA0gAMEUCIQCJoRkeEfUbcFM9TmkTGZsTwUMu\n"
"qb0c+4hLlCoOzXWuugIgHXMIP2eSJqZ6Hds6NH+KcBM5KkJFtbh2tvADmODVtvI=\n"
"-----END CERTIFICATE-----\n";

static void TestGetAttestCertExtALL(AttestationRecord *record)
{
    CfResult ret;
    HmAttestationCertExt ext = {0};
    ret = GetAttestCertExt(record, ATTESTATION_KEY_PURPOSE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_APP_ID_HAP_ID, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_APP_ID_SA_ID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_APP_ID_UNIFIED_ID, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    ret = GetAttestCertExt(record, ATTESTATION_CHALLENGE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_KEY_FLAG, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_DIGEST, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_ENC_PADDING, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_SIGN_TYPE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_VERSION_INFO, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_PURPOSE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_ID_PADDING_FLAG, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_NONCE, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_IMEI, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_SERIAL, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_MEID, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_MODEL, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_SOCID, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_UDID, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = GetAttestCertExt(record, ATTESTATION_VERSION, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
}

/**
 * @tc.name: CfAttestationTest013
 * @tc.desc: GetHmAttestationRecord, APP_ID claim value wrapped by OCTET STRING (old format) rejected
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest013, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(APP_CERT_HM, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    AttestationRecord *record = nullptr;
    CfResult ret = GetHmAttestationRecord(cert, &record);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);
    FreeHmAttestationRecord(record);
    X509_free(cert);
}

/**
 * @tc.name: CfAttestationTest020
 * @tc.desc: GetHmAttestationRecord with new format APP_ID (direct SEQUENCE) succeeds
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest020, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(APP_CERT_HM_NEW, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    AttestationRecord *record = nullptr;
    CfResult ret = GetHmAttestationRecord(cert, &record);
    ASSERT_EQ(ret, CF_SUCCESS);
    TestGetAttestCertExtALL(record);
    FreeHmAttestationRecord(record);
    X509_free(cert);
}

/**
 * @tc.name: CfAttestationTest023
 * @tc.desc: GetHmAttestationRecord, APP_ID claim value is a SEQUENCE but not a valid HmApplicationIdType, d2i fails
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest023, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(APP_CERT_HM_NEW_INVALID_APPID, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    AttestationRecord *record = nullptr;
    CfResult ret = GetHmAttestationRecord(cert, &record);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);
    FreeHmAttestationRecord(record);
    X509_free(cert);
}

static HcfAttestCertVerifyParam *GetHcfAttestCertVerifyParam(const char *in)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    if (ret != CF_SUCCESS) {
        return nullptr;
    }
    ret = HcfAttestSetVerifyParamCheckTime(param, true);
    if (ret != CF_SUCCESS) {
        HcfAttestFreeVerifyParam(param);
        return nullptr;
    }
    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(in));
    rootCa.len = strlen(in);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    if (ret != CF_SUCCESS) {
        HcfAttestFreeVerifyParam(param);
        return nullptr;
    }

    return param;
}
/**
 * @tc.name: CfAttestationTest014
 * @tc.desc: old format APP_ID cert verify succeeds, but parse extension fails
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest014, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = GetHcfAttestCertVerifyParam(APP_CERT_HM_CA_CA_CA);
    ASSERT_NE(param, nullptr);

    char *chain = nullptr;
    const char *certs[] = {APP_CERT_HM, APP_CERT_HM_CA, APP_CERT_HM_CA_CA};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);
    HmAttestationInfo *info = nullptr;
    CfResult ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestCertParseExtension(info);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);

    HcfAttestInfoFree(info);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest043
 * @tc.desc: GetDeviceActivationCertExt new format test
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest043, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(NEW_DEVICE_CERT, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    DeviceActivationCertExt *record = nullptr;
    CfResult ret = GetDeviceActivationCertExt(cert, &record);
    ASSERT_EQ(ret, CF_SUCCESS);

    HmAttestationCertExt ext = { 0 };
    ret = GetDeviceActivationExtValue(record, DEVICE_ACTIVATION_DEVICE_ID1, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ASSERT_EQ(ext.blob.size, strlen("123456789001"));
    ASSERT_EQ(memcmp(ext.blob.data, "123456789001", ext.blob.size), 0);

    ret = GetDeviceActivationExtValue(record, DEVICE_ACTIVATION_DEVICE_ID2, &ext);
    ASSERT_EQ(ret, CF_SUCCESS);
    ASSERT_EQ(ext.blob.size, strlen("123456789002"));
    ASSERT_EQ(memcmp(ext.blob.data, "123456789002", ext.blob.size), 0);

    ret = GetDeviceActivationExtValue(record, ATTESTATION_KEY_PURPOSE, &ext);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    ret = GetDeviceActivationExtValue(nullptr, DEVICE_ACTIVATION_DEVICE_ID1, &ext);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);

    FreeDeviveActiveCertExt(record);
    X509_free(cert);
}

/**
 * @tc.name: CfAttestationTest044
 * @tc.desc: old device activation format is not supported
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest044, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(APP_CERT_HM_CA, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    DeviceActivationCertExt *record = nullptr;
    CfResult ret = GetDeviceActivationCertExt(cert, &record);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);

    X509_free(cert);
}

const char *CERT_NULL_DEVICE_ID_AND_SECURITY_LEVEL = "-----BEGIN CERTIFICATE-----\n"
"MIICEDCCAbegAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwSzEPMA0GA1UECgwGVEVT\n"
"VCBYMSswKQYDVQQDDCJURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBDQSAx\n"
"MQswCQYDVQQGEwJDTjAeFw0yNTA2MTExMTE2MzJaFw00NTA0MDcxMTE2MzJaME0x\n"
"DzANBgNVBAoMBlRFU1QgWDEtMCsGA1UEAwwkVEVTVCBYIEVDQyBEZXZpY2UgQXR0\n"
"ZXN0YXRpb24gREVWSUNFMQswCQYDVQQGEwJDTjBZMBMGByqGSM49AgEGCCqGSM49\n"
"AwEHA0IABKajoZhKBUabke4UMgHfBo21qVDxcahoeuN7xkXWjZ3Y1L9xlDSimwbu\n"
"Qik4boItfPbOqgGfbV2mpZu7pVXWXmqjgYUwgYIwEAYMKwYBBAGPWwKCeAEFBAAw\n"
"EAYMKwYBBAGPWwKCeAEBBAAwHQYDVR0OBBYEFEZHzj9m6AMkUPwOSvcQlrexySFU\n"
"MB8GA1UdIwQYMBaAFLaQBh8fH+UmPI7qUZ1X8FxfFC0uMA8GA1UdEwEB/wQFMAMB\n"
"Af8wCwYDVR0PBAQDAgEGMAoGCCqGSM49BAMCA0cAMEQCIBa5ZHOp9LqbFxbcGD2H\n"
"d7YupzRWKNE8WT4Xn7AHrD28AiAbDQ3dEEzGsU91dKWU9nx5eVqGU560Lxya80SY\n"
"CnpHmw==\n"
"-----END CERTIFICATE-----";
/**
 * @tc.name: CfAttestationTest015
 * @tc.desc: test GetDeviceCertSecureLevel with null null security level
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest015, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(CERT_NULL_DEVICE_ID_AND_SECURITY_LEVEL, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    ASSERT_NE(cert, nullptr);

    DeviceCertSecureLevel *record = nullptr;
    CfResult ret = GetDeviceCertSecureLevel(cert, &record);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);
    X509_free(cert);
}

/**
 * @tc.name: CfAttestationTest016
 * @tc.desc: test GetDeviceActivationCertExt with null device
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest016, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(CERT_NULL_DEVICE_ID_AND_SECURITY_LEVEL, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    DeviceActivationCertExt *record = nullptr;
    CfResult ret = GetDeviceActivationCertExt(cert, &record);
    ASSERT_EQ(ret, CF_ERR_EXTENSION_NOT_EXIST);
    X509_free(cert);
}

const char *CERT_INVALID_DEVICE_ID_AND_SECURITY_LEVEL = "-----BEGIN CERTIFICATE-----\n"
"MIICYDCCAgagAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwSzEPMA0GA1UECgwGVEVT\n"
"VCBYMSswKQYDVQQDDCJURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBDQSAx\n"
"MQswCQYDVQQGEwJDTjAeFw0yNTA2MTExMTU3MDFaFw00NTA0MDcxMTU3MDFaME0x\n"
"DzANBgNVBAoMBlRFU1QgWDEtMCsGA1UEAwwkVEVTVCBYIEVDQyBEZXZpY2UgQXR0\n"
"ZXN0YXRpb24gREVWSUNFMQswCQYDVQQGEwJDTjBZMBMGByqGSM49AgEGCCqGSM49\n"
"AwEHA0IABN7OsIvfUXFRNlIE1dtIyyf3T2reOWXUQDT0g2PgtOhk1MjkVx97ZqjQ\n"
"Qklwlz2rJDbXOu34iSu4Pxb6KXtJv7WjgdQwgdEwWAYMKwYBBAGPWwKCeAEFBEgw\n"
"RwIBATAgAgEBBg0rBgEEAY9bAoJ4AQUBBAwxMjM0NTY3ODkwMDEwIAIBAQYNKwYB\n"
"BAGPWwKCeAEFAgQMMTIzNDU2Nzg5MDAwFwYMKwYBBAGPWwKCeAEBBAcwBgIBAQoB\n"
"MB0GA1UdDgQWBBSVRRxZG7bnarFjpfzmAAcrlC26TTAfBgNVHSMEGDAWgBS2kAYf\n"
"Hx/lJjyO6lGdV/BcXxQtLjAPBgNVHRMBAf8EBTADAQH/MAsGA1UdDwQEAwIBBjAK\n"
"BggqhkjOPQQDAgNIADBFAiBjBytvedpG7xs3n6VnnaukA9FomBNj98BuwOjOpR+5\n"
"4wIhANBWv1ZSnuAZEYUebTVSy3MsJx2j7smszcileXQLz1pz\n"
"-----END CERTIFICATE-----";

/**
 * @tc.name: CfAttestationTest017
 * @tc.desc: test GetDeviceCertSecureLevel with invalid security level or invlaid device id
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest017, TestSize.Level0)
{
    BIO *bio = BIO_new_mem_buf(CERT_INVALID_DEVICE_ID_AND_SECURITY_LEVEL, -1);
    ASSERT_NE(bio, nullptr);
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    DeviceCertSecureLevel *record = nullptr;
    CfResult ret = GetDeviceCertSecureLevel(cert, &record);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);
    X509_free(cert);

    bio = BIO_new_mem_buf(CERT_INVALID_DEVICE_ID_AND_SECURITY_LEVEL, -1);
    ASSERT_NE(bio, nullptr);
    cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    ASSERT_NE(cert, nullptr);
    BIO_free(bio);

    DeviceActivationCertExt *record2 = nullptr;
    ret = GetDeviceActivationCertExt(cert, &record2);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);
    X509_free(cert);
}

const char *CERT_INVALID_SECURITY_VERSION_VALUE = "-----BEGIN CERTIFICATE-----\n"
"MIICYTCCAgigAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwSzEPMA0GA1UECgwGVEVT\n"
"VCBYMSswKQYDVQQDDCJURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBDQSAx\n"
"MQswCQYDVQQGEwJDTjAeFw0yNTA2MTExMjAxMjdaFw00NTA0MDcxMjAxMjdaME0x\n"
"DzANBgNVBAoMBlRFU1QgWDEtMCsGA1UEAwwkVEVTVCBYIEVDQyBEZXZpY2UgQXR0\n"
"ZXN0YXRpb24gREVWSUNFMQswCQYDVQQGEwJDTjBZMBMGByqGSM49AgEGCCqGSM49\n"
"AwEHA0IABB9z62x5cIqCb0l2+94sF5puhw+h+JFXzK4xROIFKuBMF51uJ/Ru77uT\n"
"C/PgWbX+za0Lk0Qo7Ggy0Xs03flsBzOjgdYwgdMwWQYMKwYBBAGPWwKCeAEFBEkw\n"
"RwIBATAgAgEBBg0rBgEEAY9bAoJ4AQUBBAwxMjM0NTY3ODkwMDEwIAIBAQYNKwYB\n"
"BAGPWwKCeAEFAgQMMTIzNDU2Nzg5MDAyMBgGDCsGAQQBj1sCgngBAQQIMAYCAQgK\n"
"AVowHQYDVR0OBBYEFA+/RpkzfZR7XqKuSn79RaE/u/6UMB8GA1UdIwQYMBaAFLaQ\n"
"Bh8fH+UmPI7qUZ1X8FxfFC0uMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgEG\n"
"MAoGCCqGSM49BAMCA0cAMEQCIHlo2270zqNh2BCmfwFR84ht1e0JY1fcuL4+GeiT\n"
"aoJEAiBqdweHEpE3plYKuMWbVkDsC9TuY7jxUsWNm9inAuP11w==\n"
"-----END CERTIFICATE-----\n";

const char *CERT_INVALID_SECURITY_LEVEL_VALUE = "-----BEGIN CERTIFICATE-----\n"
"MIICYTCCAgigAwIBAgIFAt/cGLIwCgYIKoZIzj0EAwIwSzEPMA0GA1UECgwGVEVT\n"
"VCBYMSswKQYDVQQDDCJURVNUIFggRUNDIERldmljZSBBdHRlc3RhdGlvbiBDQSAx\n"
"MQswCQYDVQQGEwJDTjAeFw0yNTA2MTExMjE1NTJaFw00NTA0MDcxMjE1NTJaME0x\n"
"DzANBgNVBAoMBlRFU1QgWDEtMCsGA1UEAwwkVEVTVCBYIEVDQyBEZXZpY2UgQXR0\n"
"ZXN0YXRpb24gREVWSUNFMQswCQYDVQQGEwJDTjBZMBMGByqGSM49AgEGCCqGSM49\n"
"AwEHA0IABB9z62x5cIqCb0l2+94sF5puhw+h+JFXzK4xROIFKuBMF51uJ/Ru77uT\n"
"C/PgWbX+za0Lk0Qo7Ggy0Xs03flsBzOjgdYwgdMwWQYMKwYBBAGPWwKCeAEFBEkw\n"
"RwIBATAgAgEBBg0rBgEEAY9bAoJ4AQUBBAwxMjM0NTY3ODkwMDEwIAIBAQYNKwYB\n"
"BAGPWwKCeAEFAgQMMTIzNDU2Nzg5MDAyMBgGDCsGAQQBj1sCgngBAQQIMAYCAQEK\n"
"AVowHQYDVR0OBBYEFA+/RpkzfZR7XqKuSn79RaE/u/6UMB8GA1UdIwQYMBaAFLaQ\n"
"Bh8fH+UmPI7qUZ1X8FxfFC0uMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgEG\n"
"MAoGCCqGSM49BAMCA0cAMEQCIAlIo06mXpbJSgUbPO6IJzPBJhXtwhbU0bCvR1vt\n"
"OfjwAiB+tTtC4GnrYFnA+RfjmL9Qy7hHqSrg0gWbR+Wf2MwEQw==\n"
"-----END CERTIFICATE-----";

/**
 * @tc.name: CfAttestationTest018
 * @tc.desc: test GetDeviceActivationCertExt with invlaid security version value
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest018, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = GetHcfAttestCertVerifyParam(APP_CERT_HM_CA_CA_CA);
    ASSERT_NE(param, nullptr);

    char *chain = nullptr;
    const char *certs[] = {APP_CERT_HM, CERT_INVALID_SECURITY_VERSION_VALUE, APP_CERT_HM_CA_CA};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);
    HmAttestationInfo *info = nullptr;
    CfResult ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestCertParseExtension(info);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);

    HcfAttestInfoFree(info);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest019
 * @tc.desc: test GetDeviceActivationCertExt with invlaid security level value
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest019, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = GetHcfAttestCertVerifyParam(APP_CERT_HM_CA_CA_CA);
    ASSERT_NE(param, nullptr);

    char *chain = nullptr;
    const char *certs[] = {APP_CERT_HM, CERT_INVALID_SECURITY_LEVEL_VALUE, APP_CERT_HM_CA_CA};
    int num = sizeof(certs) / sizeof(certs[0]);
    int res = CreateCertChain(certs, num, &chain);
    ASSERT_EQ(res, 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);
    HmAttestationInfo *info = nullptr;
    CfResult ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestCertParseExtension(info);
    ASSERT_EQ(ret, CF_ERR_INVALID_EXTENSION);

    HcfAttestInfoFree(info);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest024
 * @tc.desc: ReadTrustCaFile, mock OPENSSL_sk_new_null returns NULL, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest024, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_mock_new_null.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, EC_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    X509OpensslMock::SetMockFlag(true);
    EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_new_null())
        .WillOnce(Return(nullptr));
    ret = HcfAttestSetVerifyParamTrustCaFile(param, caFilePath);
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest025
 * @tc.desc: ReadTrustCaFile, mock OPENSSL_sk_push returns 0, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest025, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_mock_push.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, EC_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    X509OpensslMock::SetMockFlag(true);
    EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _))
        .WillOnce(Return(0));
    ret = HcfAttestSetVerifyParamTrustCaFile(param, caFilePath);
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest026
 * @tc.desc: ReadTrustCaFile, more than MAX_CERT_NUM (20) certificates in file, expect CF_ERR_PARAMETER_CHECK
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest026, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_over_max.pem";
    std::string manyCerts;
    const int certCount = 21;
    for (int i = 0; i < certCount; i++) {
        manyCerts += EC_ROOT_CA;
        manyCerts += "\n";
    }
    ASSERT_TRUE(WriteCertFile(caFilePath, manyCerts.c_str()));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestSetVerifyParamTrustCaFile(param, caFilePath);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    HcfAttestFreeVerifyParam(param);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest027
 * @tc.desc: ReadTrustCaFile, file without any valid PEM certificate, expect CF_ERR_PARAMETER_CHECK
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest027, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_no_cert.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, "not a valid pem certificate"));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    ret = HcfAttestSetVerifyParamTrustCaFile(param, caFilePath);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    HcfAttestFreeVerifyParam(param);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest028
 * @tc.desc: ReadX509FromData, mock OPENSSL_sk_new_null returns NULL, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest028, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);

    X509OpensslMock::SetMockFlag(true);
    EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_new_null())
        .WillOnce(Return(nullptr));
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
}

/**
 * @tc.name: CfAttestationTest029
 * @tc.desc: ReadDerX509FromData, invalid DER data, d2i_X509 returns NULL, expect CF_ERR_PARAMETER_CHECK
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest029, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    uint8_t invalidDer[] = {0x30, 0x00};
    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_DER;
    rootCa.data = invalidDer;
    rootCa.len = sizeof(invalidDer);

    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    HcfAttestFreeVerifyParam(param);
}

/**
 * @tc.name: CfAttestationTest030
 * @tc.desc: ReadDerX509FromData, mock OPENSSL_sk_push returns 0, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest030, TestSize.Level0)
{
    uint8_t *der = nullptr;
    uint32_t derLen = 0;
    ASSERT_TRUE(PemCertToDer(EC_ROOT_CA, &der, &derLen));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_DER;
    rootCa.data = der;
    rootCa.len = derLen;

    X509OpensslMock::SetMockFlag(true);
    EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _))
        .WillOnce(Return(0));
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    CfFree(der);
    HcfAttestFreeVerifyParam(param);
}

/**
 * @tc.name: CfAttestationTest031
 * @tc.desc: ReadDerX509FromData, more than MAX_CERT_NUM (20) certificates, expect CF_ERR_PARAMETER_CHECK
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest031, TestSize.Level0)
{
    uint8_t *single = nullptr;
    uint32_t singleLen = 0;
    ASSERT_TRUE(PemCertToDer(EC_ROOT_CA, &single, &singleLen));

    const int certCount = 21;
    uint32_t totalLen = singleLen * certCount;
    uint8_t *chainDer = reinterpret_cast<uint8_t *>(CfMalloc(totalLen, 0));
    ASSERT_NE(chainDer, nullptr);
    for (int i = 0; i < certCount; i++) {
        ASSERT_EQ(memcpy_s(chainDer + i * singleLen, totalLen - i * singleLen, single, singleLen), EOK);
    }
    CfFree(single);

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_DER;
    rootCa.data = chainDer;
    rootCa.len = totalLen;

    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    CfFree(chainDer);
    HcfAttestFreeVerifyParam(param);
}

/**
 * @tc.name: CfAttestationTest032
 * @tc.desc: CreateTrustedCerts, mock OPENSSL_sk_new_null returns NULL on second call, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest032, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    X509OpensslMock::SetMockFlag(true);
    {
        InSequence seq;
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_new_null());
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_new_null())
            .WillOnce(Return(nullptr));
        ret = HcfAttestCertVerify(&data, param, &info);
    }
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest033
 * @tc.desc: AddTrustedCertsNoDup, mock OPENSSL_sk_value returns NULL, expect CF_ERR_PARAMETER_CHECK
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest033, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ASSERT_EQ(HcfAttestSetVerifyParamRootCa(param, &rootCa), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    X509OpensslMock::SetMockFlag(true);
    EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_value(_, _))
        .WillOnce(Return(nullptr));
    ret = HcfAttestCertVerify(&data, param, &info);
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_PARAMETER_CHECK);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest034
 * @tc.desc: AddTrustedCertsNoDup, blob and file contain the same cert, dedup by X509_cmp, expect CF_SUCCESS
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest034, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_dedup.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, EC_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ASSERT_EQ(HcfAttestSetVerifyParamRootCa(param, &rootCa), CF_SUCCESS);
    ASSERT_EQ(HcfAttestSetVerifyParamTrustCaFile(param, caFilePath), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);

    HcfAttestInfoFree(info);
    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest035
 * @tc.desc: AddTrustedCertsNoDup, mock X509_up_ref returns 0, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest035, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ASSERT_EQ(HcfAttestSetVerifyParamRootCa(param, &rootCa), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    X509OpensslMock::SetMockFlag(true);
    EXPECT_CALL(X509OpensslMock::GetInstance(), X509_up_ref(_))
        .WillOnce(Return(0));
    ret = HcfAttestCertVerify(&data, param, &info);
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest036
 * @tc.desc: AddTrustedCertsNoDup, mock OPENSSL_sk_push returns 0, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest036, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ASSERT_EQ(HcfAttestSetVerifyParamRootCa(param, &rootCa), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    X509OpensslMock::SetMockFlag(true);
    {
        InSequence seq;
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _));
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _));
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _))
            .WillOnce(Return(0));
        ret = HcfAttestCertVerify(&data, param, &info);
    }
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest037
 * @tc.desc: ReadX509FromData, encodingFormat is CF_FORMAT_PKCS7, expect CF_ERR_INVALID_CODE_FORMAT
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest037, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ASSERT_EQ(HcfAttestSetVerifyParamRootCa(param, &rootCa), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PKCS7;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_ERR_INVALID_CODE_FORMAT);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest038
 * @tc.desc: ReadX509FromData, encodingFormat is invalid value, expect CF_ERR_INVALID_CODE_FORMAT
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest038, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ASSERT_EQ(HcfAttestSetVerifyParamRootCa(param, &rootCa), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = static_cast<CfEncodingFormat>(0xFF);
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_ERR_INVALID_CODE_FORMAT);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

/**
 * @tc.name: CfAttestationTest039
 * @tc.desc: AttestCertVerify with only TrustCaFile as trust anchor, expect CF_SUCCESS
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest039, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_only.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, EC_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    ASSERT_EQ(HcfAttestSetVerifyParamTrustCaFile(param, caFilePath), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    ret = HcfAttestCertVerify(&data, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);

    HcfAttestInfoFree(info);
    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest040
 * @tc.desc: RootCa and TrustCaFile contain different root certs, union as trust set, both chains verify successfully
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest040, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_rsa.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, RSA_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EC_ROOT_CA));
    rootCa.len = strlen(EC_ROOT_CA);
    ASSERT_EQ(HcfAttestSetVerifyParamRootCa(param, &rootCa), CF_SUCCESS);
    ASSERT_EQ(HcfAttestSetVerifyParamTrustCaFile(param, caFilePath), CF_SUCCESS);

    char *ecChain = nullptr;
    const char *ecCerts[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int ecNum = sizeof(ecCerts) / sizeof(ecCerts[0]);
    ASSERT_EQ(CreateCertChain(ecCerts, ecNum, &ecChain), 0);

    CfEncodingBlob ecData = {0};
    ecData.encodingFormat = CF_FORMAT_PEM;
    ecData.data = reinterpret_cast<uint8_t *>(ecChain);
    ecData.len = strlen(ecChain);

    HmAttestationInfo *info = nullptr;
    ret = HcfAttestCertVerify(&ecData, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);
    HcfAttestInfoFree(info);
    CfFree(ecChain);

    char *rsaChain = nullptr;
    const char *rsaCerts[] = {RSA_APP_CERT, RSA_DEVICE_CERT, RSA_SUB_CA_CERT};
    int rsaNum = sizeof(rsaCerts) / sizeof(rsaCerts[0]);
    ASSERT_EQ(CreateCertChain(rsaCerts, rsaNum, &rsaChain), 0);

    CfEncodingBlob rsaData = {0};
    rsaData.encodingFormat = CF_FORMAT_PEM;
    rsaData.data = reinterpret_cast<uint8_t *>(rsaChain);
    rsaData.len = strlen(rsaChain);

    info = nullptr;
    ret = HcfAttestCertVerify(&rsaData, param, &info);
    ASSERT_EQ(ret, CF_SUCCESS);
    HcfAttestInfoFree(info);
    CfFree(rsaChain);

    HcfAttestFreeVerifyParam(param);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest041
 * @tc.desc: AddTrustedCertsNoDup with fileTrustedCerts, mock X509_up_ref returns 0, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest041, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_up_ref.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, EC_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    ASSERT_EQ(HcfAttestSetVerifyParamTrustCaFile(param, caFilePath), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT, EC_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    X509OpensslMock::SetMockFlag(true);
    EXPECT_CALL(X509OpensslMock::GetInstance(), X509_up_ref(_))
        .WillOnce(Return(0));
    ret = HcfAttestCertVerify(&data, param, &info);
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
    remove(caFilePath);
}

/**
 * @tc.name: CfAttestationTest042
 * @tc.desc: AddTrustedCertsNoDup with fileTrustedCerts, mock OPENSSL_sk_push returns 0, expect CF_ERR_CRYPTO_OPERATION
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest042, TestSize.Level0)
{
    const char *caFilePath = "./trust_ca_push.pem";
    ASSERT_TRUE(WriteCertFile(caFilePath, EC_ROOT_CA));

    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);

    ASSERT_EQ(HcfAttestSetVerifyParamTrustCaFile(param, caFilePath), CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EC_APP_CERT, EC_DEVICE_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    X509OpensslMock::SetMockFlag(true);
    {
        InSequence seq;
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _));
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _));
        EXPECT_CALL(X509OpensslMock::GetInstance(), OPENSSL_sk_push(_, _))
            .WillOnce(Return(0));
        ret = HcfAttestCertVerify(&data, param, &info);
    }
    X509OpensslMock::SetMockFlag(false);
    Mock::VerifyAndClearExpectations(&X509OpensslMock::GetInstance());

    ASSERT_EQ(ret, CF_ERR_CRYPTO_OPERATION);

    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
    remove(caFilePath);
}

const char *EXPIRED_ROOT_CA = "-----BEGIN CERTIFICATE-----\n"
    "MIIC4DCCAcigAwIBAgIBAjANBgkqhkiG9w0BAQsFADAfMR0wGwYDVQQDDBRURVNU\n"
    "IEVYUElSRUQgUk9PVCBDQTAiGA8yMDIwMDEwMTAwMDAwMFoYDzIwMjEwMTAxMDAw\n"
    "MDAwWjAfMR0wGwYDVQQDDBRURVNUIEVYUElSRUQgUk9PVCBDQTCCASIwDQYJKoZI\n"
    "hvcNAQEBBQADggEPADCCAQoCggEBANXS7lnpmPwWFFlxDhOEjN1c8tgRxFT9K0wZ\n"
    "FgHm76D3wyNuBEL+33ahvXHT7TTsoWTP0CL+DCKG0KddRchLTma+fGG2chHxFaSh\n"
    "GfNjL34BBIfGZgKSHc07FkbFIq63B5h0q+YWktVw74rq6AX4TuRGHgkhWbFordxF\n"
    "kyClfksjGYikXdLh9k6/qmUnjRHJ7RtUXq5hu7sYtxAtVkrNlDbkRsNo00RncFsi\n"
    "neFMAucAnEiBtc/UHK9bBIw/9GTvOIQER29CYLy3IzjKEMwoL8k2OJXc0lSzRQcy\n"
    "ZayR7chdH8u+cD1VNe6TL82SgZ4ww74Wn6kQEjdKvdtYIjEKUTsCAwEAAaMjMCEw\n"
    "DwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQAD\n"
    "ggEBAKo+MnaoO17S868S+E9lY4v67nD6n44VCiig0yJ2xtvrqnXNo39ep7IQOB+u\n"
    "mopVu9RqlTF6QkSPKvcKYsI/8RVaI7kAsU4yu0KDqi4+hHfsaVIpAHzlrktPjEUW\n"
    "mloP8CYXMDUhdxu0laLhUYF6AUxD1Mw17oxKy+iKty4LqF3NYKs3js3j2GExpxPo\n"
    "BBNsCS1zcE+SsMC2FIcoVLwvEGMOsm08FCuH6Q8PSisC/FW5jqPxHaUV+4s4Hc1J\n"
    "PIiMUGTrKeE+Opw/VlteBl9p55hpjK7OVv7FXyw9e0d6Bb+l0MZWqDz1mJGzRnKS\n"
    "ka026F9g7i8AYJQBxzNiw0teb54=\n"
    "-----END CERTIFICATE-----";

const char *EXPIRED_SUB_CA_CERT = "-----BEGIN CERTIFICATE-----\n"
    "MIIC3zCCAcegAwIBAgIBAjANBgkqhkiG9w0BAQsFADAfMR0wGwYDVQQDDBRURVNU\n"
    "IEVYUElSRUQgUk9PVCBDQTAiGA8yMDIwMDEwMTAwMDAwMFoYDzIwMjEwMTAxMDAw\n"
    "MDAwWjAeMRwwGgYDVQQDDBNURVNUIEVYUElSRUQgU1VCIENBMIIBIjANBgkqhkiG\n"
    "9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4aWLvgePz9YjC4ePZIC3nM5Kc9nC5Ald2Rq4\n"
    "Rr81BY7xK1YiyuqAY5Dm1jMVpGPLXUJbsMaTe3DHj0mRCDCJ8sGhZQ6ODlamh9xO\n"
    "vZxth/R5f1a2sc6W4RRlMx3Es5Th3Me2mG+rKo44/RbxuN15S+DHh86lKxhrTcpW\n"
    "sRlFJO12WAmlHCeBE4D4aS9lXlq64tvXSkBgUCLPbgbTXUEeZXkLRE6H7fZz997+\n"
    "aD849ZOW3WHMPqwQSBA7ZqdRwakE+w4dfheyKnWxEk57BiV99ef3lpKL30s+DUBt\n"
    "oKvbtK7WIofMW7iIvntp9wr0BgpXJWPNd9StkVul7SfY8KrcUwIDAQABoyMwITAP\n"
    "BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQsFAAOC\n"
    "AQEAcjWDaDPcBUzhwaomKcgPQdO8f+N/WFQ+N5XhAAi/A8yyZ+wubfyYgANhAL8M\n"
    "8ANM/JKqshvcm3Pbjl1biFxpGv4L7EiUVgPJXkRldFWgDqRRl/Ju5IR+pGrEPelS\n"
    "tEeHTpvIF/pDJp1V3WmcwTdkvyOneoSEFp5MJ/iqm06auInaiCbwFNWA5HnRehAB\n"
    "Tu/T15L7QbxxjTnKTFSHVIpwUlnnRhGwmK43WJKf++4YDHryacnkWDXvC/xFrZyN\n"
    "+XIBoRhbMi2t5VJ5S9IP4D42RFLDikB6r16Ps1ObrVyVVtWG9QueDpT8pVFsVehJ\n"
    "dxtOcErSeoaQ/QlV9C+wuR/PcA==\n"
    "-----END CERTIFICATE-----";

const char *EXPIRED_APP_CERT = "-----BEGIN CERTIFICATE-----\n"
    "MIIC2DCCAcCgAwIBAgIBAzANBgkqhkiG9w0BAQsFADAeMRwwGgYDVQQDDBNURVNU\n"
    "IEVYUElSRUQgU1VCIENBMCIYDzIwMjAwMTAxMDAwMDAwWhgPMjAyMTAxMDEwMDAw\n"
    "MDBaMBsxGTAXBgNVBAMMEFRFU1QgRVhQSVJFRCBBUFAwggEiMA0GCSqGSIb3DQEB\n"
    "AQUAA4IBDwAwggEKAoIBAQCqKVyvPEelgCd5QTGx0wu9Hzg20AobRduuKiRewb4k\n"
    "L9705eQRjlaEz26iB5Z2JuA/z1CfSCldbwzoAblgtE5Q7E9DpsriO7ACewAm483H\n"
    "zdWFu1RT0sW0p3P1WJeiSG0Za51PhzVmW3023gb+83qXU0Fr2yGWWi9amkgrxNBw\n"
    "qYt2Zn7Q1uTy5RSM/C4CvGmE9XY4TB7VyWXD0CMsdzJI3tTgeuabvrRaKS75VcjL\n"
    "iJanvKd6bD4NRIElv9tfdD1M1utpfATzrOhWL5UKU+f7nG2gONBihHvJxIaGO/9z\n"
    "BuidaheOdIRGjz0XIRPUiGy6E4gnz7XrO0q0TN9Zq8N1AgMBAAGjIDAeMAwGA1Ud\n"
    "EwEB/wQCMAAwDgYDVR0PAQH/BAQDAgWgMA0GCSqGSIb3DQEBCwUAA4IBAQCGKWkV\n"
    "+CCFlTarkxYCW4a5vnvhtXW8sHKqXmKJLk6olCNsTTuNEmBnZY319s4JI7RM8Ltb\n"
    "Em1mYNV89XCS44RpSfsbeesrhfXReLPGv06PtwbtUwcfuKm9RXTkdQexABAAiump\n"
    "E13fVr1NFzi2Hj0FgTDq04jwWpuQSAcmyKKpymvGH/GXVkf37XHdAu3AwawGwKoo\n"
    "pS/vPSIa1W2PGVWQRddC/guucAQbNOwG04QbZTHq3DrELimaIgVkgiJ3Zdmqoqpz\n"
    "6djs5zVqDX5GSf2yItqifLZ0Hgw3PoIm+JzsN36YBD4vAAqQ8IU7BV6kjrnmxz93\n"
    "aKQPXGIoMJRPwtXO\n"
    "-----END CERTIFICATE-----";

/**
 * @tc.name: CfAttestationTest045
 * @tc.desc: attestation cert verify skips validity check when checkTime is false
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest045, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = nullptr;
    CfResult ret = HcfAttestCreateVerifyParam(&param);
    ASSERT_EQ(ret, CF_SUCCESS);
    ret = HcfAttestSetVerifyParamCheckTime(param, false);
    ASSERT_EQ(ret, CF_SUCCESS);

    CfEncodingBlob rootCa = {0};
    rootCa.encodingFormat = CF_FORMAT_PEM;
    rootCa.data = reinterpret_cast<uint8_t *>(const_cast<char *>(EXPIRED_ROOT_CA));
    rootCa.len = strlen(EXPIRED_ROOT_CA);
    ret = HcfAttestSetVerifyParamRootCa(param, &rootCa);
    ASSERT_EQ(ret, CF_SUCCESS);

    char *chain = nullptr;
    const char *certs[] = {EXPIRED_APP_CERT, EXPIRED_SUB_CA_CERT};
    int num = sizeof(certs) / sizeof(certs[0]);
    ASSERT_EQ(CreateCertChain(certs, num, &chain), 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);

    HmAttestationInfo *info = nullptr;
    ret = HcfAttestCertVerify(&data, param, &info);

    HcfAttestInfoFree(info);
    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
    ASSERT_EQ(ret, CF_SUCCESS);
}

/**
 * @tc.name: CfAttestationTest046
 * @tc.desc: Parse extension failure must not be cached: a second call reports the same error and the
 *           partially parsed extension fields are reset.
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest046, TestSize.Level0)
{
    HcfAttestCertVerifyParam *param = GetHcfAttestCertVerifyParam(APP_CERT_HM_CA_CA_CA);
    ASSERT_NE(param, nullptr);

    char *chain = nullptr;
    const char *certs[] = {APP_CERT_HM, CERT_INVALID_SECURITY_VERSION_VALUE, APP_CERT_HM_CA_CA};
    int res = CreateCertChain(certs, sizeof(certs) / sizeof(certs[0]), &chain);
    ASSERT_EQ(res, 0);

    CfEncodingBlob data = {0};
    data.encodingFormat = CF_FORMAT_PEM;
    data.data = reinterpret_cast<uint8_t *>(chain);
    data.len = strlen(chain);
    HmAttestationInfo *info = nullptr;
    ASSERT_EQ(HcfAttestCertVerify(&data, param, &info), CF_SUCCESS);

    EXPECT_EQ(HcfAttestCertParseExtension(info), CF_ERR_INVALID_EXTENSION);
    EXPECT_EQ(HcfAttestCertParseExtension(info), CF_ERR_INVALID_EXTENSION);

    HcfAttestInfoFree(info);
    HcfAttestFreeVerifyParam(param);
    CfFree(chain);
}

static void AppendDerLength(std::vector<uint8_t> &out, size_t len)
{
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFF) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(len));
    } else {
        out.push_back(0x82);
        // Each byte holds 8 bits; encode the length as two big-endian bytes.
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(len & 0xFF));
    }
}

static std::vector<uint8_t> BuildDerSequence(const std::vector<uint8_t> &content)
{
    std::vector<uint8_t> out;
    out.push_back(0x30);
    AppendDerLength(out, content.size());
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

static X509 *CreateX509WithRawExt(const char *oid, const std::vector<uint8_t> &der)
{
    X509 *cert = X509_new();
    if (cert == nullptr) {
        return nullptr;
    }
    ASN1_OBJECT *obj = OBJ_txt2obj(oid, 1);
    ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
    if (obj == nullptr || value == nullptr) {
        ASN1_OBJECT_free(obj);
        ASN1_OCTET_STRING_free(value);
        X509_free(cert);
        return nullptr;
    }
    if (!der.empty() &&
        ASN1_OCTET_STRING_set(value, der.data(), static_cast<int>(der.size())) != 1) {
        ASN1_OBJECT_free(obj);
        ASN1_OCTET_STRING_free(value);
        X509_free(cert);
        return nullptr;
    }
    X509_EXTENSION *ext = X509_EXTENSION_create_by_OBJ(nullptr, obj, 0, value);
    ASN1_OBJECT_free(obj);
    ASN1_OCTET_STRING_free(value);
    if (ext == nullptr) {
        X509_free(cert);
        return nullptr;
    }
    if (X509_add_ext(cert, ext, -1) != 1) {
        X509_EXTENSION_free(ext);
        X509_free(cert);
        return nullptr;
    }
    X509_EXTENSION_free(ext);
    return cert;
}

static std::vector<uint8_t> BuildAttestationExt(uint32_t claimNum)
{
    std::vector<uint8_t> content = { 0x02, 0x01, 0x01 };
    const uint8_t claim[] = {
        0x30, 0x0A, 0x02, 0x01, 0x00, 0x06, 0x02, 0x2A, 0x03, 0x02, 0x01, 0x01
    };
    for (uint32_t i = 0; i < claimNum; i++) {
        content.insert(content.end(), claim, claim + sizeof(claim));
    }
    return BuildDerSequence(content);
}

static std::vector<uint8_t> BuildDeviceActivationExt(uint32_t itemNum)
{
    std::vector<uint8_t> content;
    const uint8_t item[] = {
        0x30, 0x07, 0x06, 0x02, 0x2A, 0x03, 0x02, 0x01, 0x01
    };
    for (uint32_t i = 0; i < itemNum; i++) {
        content.insert(content.end(), item, item + sizeof(item));
    }
    return BuildDerSequence(content);
}

static const char *ATTESTATION_EXT_OID_STR = "1.3.6.1.4.1.2011.2.376.1.3";
static const char *DEVICE_ACTIVATION_EXT_OID_STR = "1.3.6.1.4.1.2011.2.376.1.5";

/**
 * @tc.name: CfAttestationTest047
 * @tc.desc: Attestation prescan accepts normal sequence and rejects empty sequence
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest047, TestSize.Level0)
{
    const std::vector<uint8_t> validAttestation = { 0x30, 0x03, 0x02, 0x01, 0x05 };
    X509 *cert = CreateX509WithRawExt(ATTESTATION_EXT_OID_STR, validAttestation);
    ASSERT_NE(cert, nullptr);
    AttestationRecord *record = nullptr;
    EXPECT_EQ(GetHmAttestationRecord(cert, &record), CF_SUCCESS);
    ASSERT_NE(record, nullptr);
    FreeHmAttestationRecord(record);
    X509_free(cert);

    const std::vector<uint8_t> emptySeq = { 0x30, 0x00 };
    cert = CreateX509WithRawExt(ATTESTATION_EXT_OID_STR, emptySeq);
    ASSERT_NE(cert, nullptr);
    record = nullptr;
    EXPECT_EQ(GetHmAttestationRecord(cert, &record), CF_ERR_EXTENSION_NOT_EXIST);
    FreeHmAttestationRecord(record);
    X509_free(cert);

    const std::vector<uint8_t> validItem = {
        0x30, 0x07, 0x06, 0x02, 0x2A, 0x03, 0x02, 0x01, 0x01
    };
    cert = CreateX509WithRawExt(DEVICE_ACTIVATION_EXT_OID_STR, BuildDerSequence(validItem));
    ASSERT_NE(cert, nullptr);
    DeviceActivationCertExt *activation = nullptr;
    EXPECT_EQ(GetDeviceActivationCertExt(cert, &activation), CF_SUCCESS);
    ASSERT_NE(activation, nullptr);
    FreeDeviveActiveCertExt(activation);
    X509_free(cert);

    cert = CreateX509WithRawExt(DEVICE_ACTIVATION_EXT_OID_STR, emptySeq);
    ASSERT_NE(cert, nullptr);
    activation = nullptr;
    EXPECT_EQ(GetDeviceActivationCertExt(cert, &activation), CF_ERR_EXTENSION_NOT_EXIST);
    FreeDeviveActiveCertExt(activation);
    X509_free(cert);
}

/**
 * @tc.name: CfAttestationTest048
 * @tc.desc: Attestation prescan ignores trailing bytes like d2i and rejects malformed sequence encodings
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest048, TestSize.Level0)
{
    const std::vector<uint8_t> attTrailing = { 0x30, 0x03, 0x02, 0x01, 0x05, 0xFF };
    X509 *cert = CreateX509WithRawExt(ATTESTATION_EXT_OID_STR, attTrailing);
    ASSERT_NE(cert, nullptr);
    AttestationRecord *record = nullptr;
    EXPECT_EQ(GetHmAttestationRecord(cert, &record), CF_SUCCESS);
    ASSERT_NE(record, nullptr);
    FreeHmAttestationRecord(record);
    X509_free(cert);

    const std::vector<uint8_t> devTrailing = {
        0x30, 0x09, 0x30, 0x07, 0x06, 0x02, 0x2A, 0x03, 0x02, 0x01, 0x01, 0xFF
    };
    cert = CreateX509WithRawExt(DEVICE_ACTIVATION_EXT_OID_STR, devTrailing);
    ASSERT_NE(cert, nullptr);
    DeviceActivationCertExt *activation = nullptr;
    EXPECT_EQ(GetDeviceActivationCertExt(cert, &activation), CF_SUCCESS);
    ASSERT_NE(activation, nullptr);
    FreeDeviveActiveCertExt(activation);
    X509_free(cert);

    const std::vector<std::vector<uint8_t>> malformedCases = {
        { 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00 },           // indefinite length
        { 0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0x02, 0x01, 0x05 }, // overlong length
        { 0x30, 0x05, 0x02, 0x01, 0x05 },                       // truncated sequence
    };
    for (const auto &der : malformedCases) {
        cert = CreateX509WithRawExt(ATTESTATION_EXT_OID_STR, der);
        ASSERT_NE(cert, nullptr);
        record = nullptr;
        EXPECT_EQ(GetHmAttestationRecord(cert, &record), CF_ERR_INVALID_EXTENSION);
        FreeHmAttestationRecord(record);
        X509_free(cert);

        cert = CreateX509WithRawExt(DEVICE_ACTIVATION_EXT_OID_STR, der);
        ASSERT_NE(cert, nullptr);
        activation = nullptr;
        EXPECT_EQ(GetDeviceActivationCertExt(cert, &activation), CF_ERR_INVALID_EXTENSION);
        FreeDeviveActiveCertExt(activation);
        X509_free(cert);
    }
}

/**
 * @tc.name: CfAttestationTest049
 * @tc.desc: Attestation prescan enforces claim count boundary
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest049, TestSize.Level0)
{
    X509 *cert = CreateX509WithRawExt(ATTESTATION_EXT_OID_STR, BuildAttestationExt(128));
    ASSERT_NE(cert, nullptr);
    AttestationRecord *record = nullptr;
    EXPECT_EQ(GetHmAttestationRecord(cert, &record), CF_SUCCESS);
    ASSERT_NE(record, nullptr);
    FreeHmAttestationRecord(record);
    X509_free(cert);

    cert = CreateX509WithRawExt(ATTESTATION_EXT_OID_STR, BuildAttestationExt(129));
    ASSERT_NE(cert, nullptr);
    record = nullptr;
    EXPECT_EQ(GetHmAttestationRecord(cert, &record), CF_ERR_INVALID_EXTENSION);
    FreeHmAttestationRecord(record);
    X509_free(cert);
}

/**
 * @tc.name: CfAttestationTest050
 * @tc.desc: Device activation prescan enforces item count boundary
 * @tc.type: FUNC
 * @tc.require: NA
 */
HWTEST_F(CfAttestationTest, CfAttestationTest050, TestSize.Level0)
{
    X509 *cert = CreateX509WithRawExt(DEVICE_ACTIVATION_EXT_OID_STR, BuildDeviceActivationExt(32));
    ASSERT_NE(cert, nullptr);
    DeviceActivationCertExt *activation = nullptr;
    EXPECT_EQ(GetDeviceActivationCertExt(cert, &activation), CF_SUCCESS);
    ASSERT_NE(activation, nullptr);
    FreeDeviveActiveCertExt(activation);
    X509_free(cert);

    cert = CreateX509WithRawExt(DEVICE_ACTIVATION_EXT_OID_STR, BuildDeviceActivationExt(33));
    ASSERT_NE(cert, nullptr);
    activation = nullptr;
    EXPECT_EQ(GetDeviceActivationCertExt(cert, &activation), CF_ERR_INVALID_EXTENSION);
    FreeDeviveActiveCertExt(activation);
    X509_free(cert);
}

} // namespace
