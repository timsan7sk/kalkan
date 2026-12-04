package kalkan

import "strconv"

// ErrorCode represents a KalkanCrypt runtime status/error code.
type ErrorCode int64

// String returns the human-readable label for the error code.
func (t ErrorCode) String() string {
	if v, ok := errorLabels[t]; ok {
		return v
	}
	return "Unknown error code."
}

// Hex returns the hexadecimal representation of the error code.
func (t ErrorCode) Hex() string {
	return "0x" + strconv.FormatInt(int64(t), 16)
}

const (
	ErrorCodeOK                           ErrorCode = 0x00000000
	ErrorCodeInitError                    ErrorCode = 0x08F00001
	ErrorCodeReadPKCS12                   ErrorCode = 0x08F00002
	ErrorCodeOpenPKCS12                   ErrorCode = 0x08F00003
	ErrorCodeInvalidExtID                 ErrorCode = 0x08F00004
	ErrorCodeBufferTooSmall               ErrorCode = 0x08F00005
	ErrorCodeCertParse                    ErrorCode = 0x08F00006
	ErrorCodeInvalidFlag                  ErrorCode = 0x08F00007
	ErrorCodeOpenFile                     ErrorCode = 0x08F00008
	ErrorCodeInvalidPassword              ErrorCode = 0x08F00009
	ErrorCodeCertWrongDate                ErrorCode = 0x08F0000a
	ErrorCodeCertExpired                  ErrorCode = 0x08F0000b
	ErrorCodeIsNotCACert                  ErrorCode = 0x08F0000c
	ErrorCodeAllocMemory                  ErrorCode = 0x08F0000d
	ErrorCodeCheckChain                   ErrorCode = 0x08F0000e
	ErrorCodeCACertKeyUsage               ErrorCode = 0x08F0000f
	ErrorCodeCertValidType                ErrorCode = 0x08F00010
	ErrorCodeBadCRLFormat                 ErrorCode = 0x08F00011
	ErrorCodeLoadCRL                      ErrorCode = 0x08F00012
	ErrorCodeLoadCRLs                     ErrorCode = 0x08F00013
	ErrorCodeUnknownAlg                   ErrorCode = 0x08F00015
	ErrorCodeKeyNotFound                  ErrorCode = 0x08F00016
	ErrorCodeSignInit                     ErrorCode = 0x08F00017
	ErrorCodeSign                         ErrorCode = 0x08F00018
	ErrorCodeEncode                       ErrorCode = 0x08F00019
	ErrorCodeEncrypt                      ErrorCode = ErrorCodeEncode // Deprecated: use ErrorCodeEncode.
	ErrorCodeInvalidFlags                 ErrorCode = 0x08F0001a
	ErrorCodeCertNotFound                 ErrorCode = 0x08F0001b
	ErrorCodeVerifySign                   ErrorCode = 0x08F0001c
	ErrorCodeBase64Decode                 ErrorCode = 0x08F0001d
	ErrorCodeBase64Decrypt                ErrorCode = ErrorCodeBase64Decode // Deprecated: use ErrorCodeBase64Decode.
	ErrorCodeUnknownCMSFormat             ErrorCode = 0x08F0001e
	ErrorCodeGetHash                      ErrorCode = 0x08F0001f
	ErrorCodeCACertNotFound               ErrorCode = 0x08F00020
	ErrorCodeXMLSecInit                   ErrorCode = 0x08F00021
	ErrorCodeLoadTrustedCerts             ErrorCode = 0x08F00022
	ErrorCodeSignInvalid                  ErrorCode = 0x08F00023
	ErrorCodeNoSignFound                  ErrorCode = 0x08F00024
	ErrorCodeDecode                       ErrorCode = 0x08F00025
	ErrorCodeDecrypt                      ErrorCode = ErrorCodeDecode // Deprecated: use ErrorCodeDecode.
	ErrorCodeXMLParse                     ErrorCode = 0x08F00026
	ErrorCodeXMLAddID                     ErrorCode = 0x08F00027
	ErrorCodeXMLInternal                  ErrorCode = 0x08F00028
	ErrorCodeXMLSetSign                   ErrorCode = 0x08F00029
	ErrorCodeOpenSSL                      ErrorCode = 0x08F0002a
	ErrorCodeEngineInit                   ErrorCode = 0x08F0002b
	ErrorCodeNoTokenFound                 ErrorCode = 0x08F0002c
	ErrorCodeOCSPAddCert                  ErrorCode = 0x08F0002d
	ErrorCodeOCSPParseURL                 ErrorCode = 0x08F0002e
	ErrorCodeOCSPAddHost                  ErrorCode = 0x08F0002f
	ErrorCodeOCSPReq                      ErrorCode = 0x08F00030
	ErrorCodeOCSPConnecting               ErrorCode = 0x08F00031
	ErrorCodeVerifyNoData                 ErrorCode = 0x08F00032
	ErrorCodeIDAttrNotFound               ErrorCode = 0x08F00033
	ErrorCodeIDRange                      ErrorCode = 0x08F00034
	ErrorCodeXMLKeyDup                    ErrorCode = 0x08F00035
	ErrorCodeXMLKeyCreate                 ErrorCode = 0x08F00036
	ErrorCodeReaderNotFound               ErrorCode = 0x08F00037
	ErrorCodeGetCertProp                  ErrorCode = 0x08F00038
	ErrorCodeSignFormat                   ErrorCode = 0x08F00039
	ErrorCodeInDataFormat                 ErrorCode = 0x08F0003a
	ErrorCodeOutDataFormat                ErrorCode = 0x08F0003b
	ErrorCodeVerifyInit                   ErrorCode = 0x08F0003c
	ErrorCodeVerify                       ErrorCode = 0x08F0003d
	ErrorCodeHash                         ErrorCode = 0x08F0003e
	ErrorCodeSignHash                     ErrorCode = 0x08F0003f
	ErrorCodeCACertsNotFound              ErrorCode = 0x08F00040
	ErrorCodeCertTimeInvalid              ErrorCode = 0x08F00042
	ErrorCodeConvert                      ErrorCode = 0x08F00043
	ErrorCodeGenQueryTSA                  ErrorCode = 0x08F00044
	ErrorCodeCreateObj                    ErrorCode = 0x08F00045
	ErrorCodeCreateNoNce                  ErrorCode = 0x08F00046
	ErrorCodeHTTP                         ErrorCode = 0x08F00047
	ErrorCodeCAdESBESFailed               ErrorCode = 0x08F00048
	ErrorCodeCAdESTFailed                 ErrorCode = 0x08F00049
	ErrorCodeNoTSAToken                   ErrorCode = 0x08F0004a
	ErrorCodeInvalidHashLen               ErrorCode = 0x08F0004b
	ErrorCodeGenRand                      ErrorCode = 0x08F0004c
	ErrorCodeSoapNS                       ErrorCode = 0x08F0004d
	ErrorCodeGetPubKey                    ErrorCode = 0x08F0004e
	ErrorCodeGetCertInfo                  ErrorCode = 0x08F0004f
	ErrorCodeFileRead                     ErrorCode = 0x08F00050
	ErrorCodeCheckHash                    ErrorCode = 0x08F00051
	ErrorCodeZipExtract                   ErrorCode = 0x08F00052
	ErrorCodeNoManifestFile               ErrorCode = 0x08F00053
	ErrorCodeVerifyTSHash                 ErrorCode = 0x08F00054
	ErrorCodeXADESTFailed                 ErrorCode = 0x08F00055
	ErrorCodeOCSPRespStatMalformedRequest ErrorCode = 0x08F00056
	ErrorCodeOCSPRespStatInternal         ErrorCode = 0x08F00057
	ErrorCodeOCSPRespStatTryLater         ErrorCode = 0x08F00058
	ErrorCodeOCSPRespStatSigRequired      ErrorCode = 0x08F00059
	ErrorCodeOCSPRespStatUnauthorized     ErrorCode = 0x08F0005a
	ErrorCodeVerifyIssuerSerialV2         ErrorCode = 0x08F0005b
	ErrorCodeOCSPCheckCertFromResp        ErrorCode = 0x08F0005c
	ErrorCodeExpiredCRL                   ErrorCode = 0x08F0005d
	ErrorCodeAddEntryToX509Name           ErrorCode = 0x08F0005e
	ErrorCodeAddSubjKeyID                 ErrorCode = 0x08F0005f
	ErrorCodeCreateX509Req                ErrorCode = 0x08F00060
	ErrorCodePubKeyParse                  ErrorCode = 0x08F00061
	ErrorCodeLibraryNotInit               ErrorCode = 0x08F00101
	ErrorCodeEngineLoad                   ErrorCode = 0x08F00200
	ErrorCodeInData                       ErrorCode = 0x08F00300
	ErrorCodeCertStatusOK                 ErrorCode = 0x08F00400
	ErrorCodeCertStatusRevoked            ErrorCode = 0x08F00401
	ErrorCodeCertStatusUnknown            ErrorCode = 0x08F00402
)

var errorLabels = map[ErrorCode]string{
	ErrorCodeOK:                           "No error.",
	ErrorCodeInitError:                    "Library initialization error.",
	ErrorCodeReadPKCS12:                   "Unable to read PKCS#12 file.",
	ErrorCodeOpenPKCS12:                   "Unable to open PKCS#12 file.",
	ErrorCodeInvalidExtID:                 "Invalid certificate extension identifier.",
	ErrorCodeBufferTooSmall:               "Buffer size is too small.",
	ErrorCodeCertParse:                    "Unable to parse the certificate.",
	ErrorCodeInvalidFlag:                  "Invalid flag.",
	ErrorCodeOpenFile:                     "Can't open file.",
	ErrorCodeInvalidPassword:              "Wrong password.",
	ErrorCodeCertWrongDate:                "Certificate validity period has not begun.",
	ErrorCodeCertExpired:                  "Certificate has expired.",
	ErrorCodeIsNotCACert:                  "Certificate is not a CA certificate.",
	ErrorCodeAllocMemory:                  "Unable to allocate memory.",
	ErrorCodeCheckChain:                   "CA certificate or user certificate not found when checking chain.",
	ErrorCodeCACertKeyUsage:               "Invalid CA certificate KeyUsage extension.",
	ErrorCodeCertValidType:                "Invalid certificate validation type.",
	ErrorCodeBadCRLFormat:                 "Incorrect CRL format.",
	ErrorCodeLoadCRL:                      "Unable to load CRL.",
	ErrorCodeLoadCRLs:                     "Unable to load CRLs.",
	ErrorCodeUnknownAlg:                   "Unknown signature algorithm.",
	ErrorCodeKeyNotFound:                  "User's private key not found.",
	ErrorCodeSignInit:                     "Unable to initialize signature manager.",
	ErrorCodeSign:                         "Failed to generate digital signature.",
	ErrorCodeEncode:                       "Encoding error.",
	ErrorCodeInvalidFlags:                 "Invalid flags.",
	ErrorCodeCertNotFound:                 "User certificate not found.",
	ErrorCodeVerifySign:                   "Error verifying signature.",
	ErrorCodeBase64Decode:                 "Error decoding from Base64.",
	ErrorCodeUnknownCMSFormat:             "Unknown CMS format.",
	ErrorCodeGetHash:                      "Error obtaining hash.",
	ErrorCodeCACertNotFound:               "CA certificate not found.",
	ErrorCodeXMLSecInit:                   "Error initializing XMLSec.",
	ErrorCodeLoadTrustedCerts:             "Error loading trusted certificates.",
	ErrorCodeSignInvalid:                  "Invalid signature.",
	ErrorCodeNoSignFound:                  "Signature not found in input data.",
	ErrorCodeDecode:                       "Decoding error.",
	ErrorCodeXMLParse:                     "Unable to parse XML.",
	ErrorCodeXMLAddID:                     "Failed to add ID attribute.",
	ErrorCodeXMLInternal:                  "Error while working with XML.",
	ErrorCodeXMLSetSign:                   "Failed to sign XML.",
	ErrorCodeOpenSSL:                      "OpenSSL error.",
	ErrorCodeEngineInit:                   "Failed to initialize crypto engine.",
	ErrorCodeNoTokenFound:                 "Token not found.",
	ErrorCodeOCSPAddCert:                  "Failed to add certificate to OCSP.",
	ErrorCodeOCSPParseURL:                 "Unable to parse OCSP URL.",
	ErrorCodeOCSPAddHost:                  "Failed to add host to OCSP request.",
	ErrorCodeOCSPReq:                      "Failed to build OCSP request.",
	ErrorCodeOCSPConnecting:               "Error connecting to OCSP responder.",
	ErrorCodeVerifyNoData:                 "No input data for verification.",
	ErrorCodeIDAttrNotFound:               "ID attribute not found.",
	ErrorCodeIDRange:                      "Invalid identifier range.",
	ErrorCodeXMLKeyDup:                    "Failed to duplicate XML key.",
	ErrorCodeXMLKeyCreate:                 "Failed to create XML key.",
	ErrorCodeReaderNotFound:               "Reader not found.",
	ErrorCodeGetCertProp:                  "Failed to get certificate attribute value.",
	ErrorCodeSignFormat:                   "Unknown signature format.",
	ErrorCodeInDataFormat:                 "Unknown input data format.",
	ErrorCodeOutDataFormat:                "Unknown output data format.",
	ErrorCodeVerifyInit:                   "Unable to initialize signature verification manager.",
	ErrorCodeVerify:                       "Failed to verify digital signature.",
	ErrorCodeHash:                         "Failed to hash the data.",
	ErrorCodeSignHash:                     "Failed to sign hashed data.",
	ErrorCodeCACertsNotFound:              "CA certificate not found in store.",
	ErrorCodeCertTimeInvalid:              "Certificate has expired or is not yet valid.",
	ErrorCodeConvert:                      "Error converting certificate to X509 structure.",
	ErrorCodeGenQueryTSA:                  "Error generating timestamp request.",
	ErrorCodeCreateObj:                    "Error writing OID to ASN.1 structure.",
	ErrorCodeCreateNoNce:                  "Error generating nonce.",
	ErrorCodeHTTP:                         "HTTP error.",
	ErrorCodeCAdESBESFailed:               "Error checking CAdES-BES extension in CMS.",
	ErrorCodeCAdESTFailed:                 "Error verifying TSA token signature.",
	ErrorCodeNoTSAToken:                   "Signature does not contain a TSA token.",
	ErrorCodeInvalidHashLen:               "Invalid hash length.",
	ErrorCodeGenRand:                      "Random number generation error.",
	ErrorCodeSoapNS:                       "SOAP message namespace/headers not found.",
	ErrorCodeGetPubKey:                    "Error exporting public key.",
	ErrorCodeGetCertInfo:                  "Error retrieving certificate information.",
	ErrorCodeFileRead:                     "Error reading file.",
	ErrorCodeCheckHash:                    "Hash mismatch.",
	ErrorCodeZipExtract:                   "Unable to extract archive.",
	ErrorCodeNoManifestFile:               "Manifest file not found.",
	ErrorCodeVerifyTSHash:                 "Failed to verify timestamp signature hash.",
	ErrorCodeXADESTFailed:                 "XAdES-T signature verification error.",
	ErrorCodeOCSPRespStatMalformedRequest: "OCSP malformed request.",
	ErrorCodeOCSPRespStatInternal:         "OCSP internal error.",
	ErrorCodeOCSPRespStatTryLater:         "OCSP responder busy, try later.",
	ErrorCodeOCSPRespStatSigRequired:      "OCSP request signature required.",
	ErrorCodeOCSPRespStatUnauthorized:     "OCSP request unauthorized.",
	ErrorCodeVerifyIssuerSerialV2:         "Failed to verify IssuerSerialV2 in XAdES.",
	ErrorCodeOCSPCheckCertFromResp:        "Error verifying OCSP responder certificate.",
	ErrorCodeExpiredCRL:                   "Certificate revocation list has expired.",
	ErrorCodeAddEntryToX509Name:           "Error adding entry to X509 name.",
	ErrorCodeAddSubjKeyID:                 "Error adding SubjectKeyID extension.",
	ErrorCodeCreateX509Req:                "Error creating X509 certificate request.",
	ErrorCodePubKeyParse:                  "Error parsing public key.",
	ErrorCodeLibraryNotInit:               "The library is not initialized.",
	ErrorCodeEngineLoad:                   "Error loading crypto engine.",
	ErrorCodeInData:                       "Invalid input parameters.",
	ErrorCodeCertStatusOK:                 "Certificate status is valid.",
	ErrorCodeCertStatusRevoked:            "Certificate status is revoked.",
	ErrorCodeCertStatusUnknown:            "Certificate status is unknown.",
}
