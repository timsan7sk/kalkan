|[![NCA](nca_icon.png)](https://pki.gov.kz/)| **Go wrapper for the [KalkanCrypt](https://sdk.pki.gov.kz/) library.** |
|:-----------------------------------------------------:|:---------------------------------------------------------------|

#### Functionality ####

Go CGO bindings for the `KalkanCrypt` cryptographic library (PKI / NCA RK), covering CMS/raw signing and verification, XMLDSig/WS-Security signing and verification, GOST/SHA-256 hashing, X.509 certificate inspection and chain/OCSP/CRL validation, TSA timestamping, and proxy configuration.

#### Example ####

```go
package main

import (
	"fmt"
	"os"

	"pki.gov.kz/go/kalkan"
)

func main() {
	mod, err := kalkan.Open("libkalkancryptwr-64.so.2")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if err := mod.Init(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
```

#### Testing ####

Copy `tests/testdata/config.example.json` to your local test configuration file `tests/testdata/config.local.json` and set paths to your PKCS#12 keystore, password file, certificate, and CA chain. To enable the dual-signer CMS test (`TestVerifyDataByCertIDMultiSign`), also set `p12_path_2` and `password_file_2` (otherwise it is skipped automatically).

Run offline integration tests:

```sh
go test -v -race -count=1 ./tests
```

Run with live OCSP/TSA network checks (add `-prod` for production endpoints, `-stress` for memory-leak tests, `-hw-token` for hardware token tests):

```sh
go test -v -race -count=1 ./tests -network
```

On FreeBSD, disable ASLR when running Go's race detector:

```sh
proccontrol -m aslr -s disable go test -v -race -count=1 ./tests -network
```

#### Supported Functions ####

| KC_Function_List | C | Go | Test | Description |
|:-----------------|:-:|:--:|:----:|:------------|
| KC_Init | + | + | + | Initializes the library. |
| KC_InitDebug | + | + | + | Enables writing the library's log to a file. |
| KC_GetTokens | + | + | + | Obtains a pointer to a string of connected storage devices and their number (requires `-hw-token`). |
| KC_GetCertificatesList | + | + | + | Obtains list of certificates as a string and their number (requires hardware token). |
| KC_LoadKeyStore | + | + | + | Loads keys/certificates from storage. |
| X509LoadCertificateFromFile | + | + | + | Loads a certificate from a file. |
| X509LoadCertificateFromBuffer | + | + | + | Loads a certificate from memory. |
| X509ExportCertificateFromStore | + | + | + | Exports a certificate from the storage. |
| X509CertificateGetInfo | + | + | + | Obtains field/extension values from the certificate. |
| X509ValidateCertificate | + | + | + | Performs certificate verification, validity check, certificate chain building, OCSP or CRL revocation check. |
| HashData | + | + | + | Hashes data. |
| SignData | + | + | + | Signs the data. |
| SignDataArchive | - | - | - | |
| SignHash | + | + | + | Signs the input hashed data. |
| SignWSSE | + | + | + | Signs a SOAP message according to the WS-Security specification. |
| SignXML | + | + | + | Signs XML file. |
| VerifyData | + | + | + | Provides signature verification. |
| VerifyXML | + | + | + | Provides signature verification of XML data. |
| UVerifyData | - | - | - | Provides signature verification. |
| KC_GetLastError | + | + | + | Obtains error code of the functions operation. |
| KC_GetLastErrorString | + | + | + | Obtains protocol of the functions operation. |
| KC_getSigAlgFromXML | + | + | + | Obtains XML signature algorithm. |
| KC_getCertFromXML | + | + | + | Obtains certificate from XML. |
| KC_XMLFinalize | + | + | + | Frees memory and resets XML signing state. |
| KC_Finalize | + | + | + | Frees resources occupied by the KalkanCrypt crypto provider and terminates the library. |
| TSASetUrl | + | + | + | Sets TSA service addresses. |
| KC_GetTimeFromSig | + | + | + | Obtains the signature time. |
| KC_SetProxy | + | + | + | Sets proxy server settings. |
| KC_InsertTStoCMS | - | - | - | |
| KC_GetSignInfosFromDoc | - | - | - | |
| KC_CreateCMSfromDraftSign | - | - | - | |
| KC_GetTSfromDraftSign | - | - | - | |
| KC_CreateXAdESfromCloudStorage | - | - | - | |
| KC_GenerateX509ReqFL | - | - | - | |
| KC_AddSignatureToX509Req | - | - | - | |
| ZipConSign | - | - | - | Signs a file and then places it in a zip container. |
| ZipConVerify | - | - | - | Verifies the signature of a zip container. |
| KC_GetCertFromCMS | + | + | + | Obtains certificate from CMS format data. |
| KC_getCertFromZipFile | - | - | - | Obtains certificate from ZIP file. |