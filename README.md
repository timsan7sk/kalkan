|[![NCA](nca_icon.png)](https://pki.gov.kz/)| **Go wrapper for the [KalkanCrypt](https://sdk.pki.gov.kz/) library.** |
|:-----------------------------------------------------:|:---------------------------------------------------------------|

#### Functionality ####

Go CGO bindings for the `KalkanCrypt` cryptographic library (PKI / NCA RK), covering CMS/raw signing and verification, XMLDSig/WS-Security signing and verification, GOST/SHA-256 hashing, X.509 certificate inspection and chain/OCSP/CRL validation, TSA timestamping, JWT signing/verification, and proxy configuration.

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

The repository has two layers of tests:
- **Unit tests (`.` and `./jwt`)** — offline tests with no dependency on `libkalkancryptwr`, PKCS#12 keystores, or network access.
- **Integration tests (`./tests`)** — end-to-end tests against `libkalkancryptwr` (CMS, XMLDSig, WSSE, X.509, JWT, concurrency, memory-leak stress, and optional live OCSP/TSA and hardware-token checks).

##### Configuration for Integration Tests #####

Copy `tests/testdata/config.example.json` to `tests/testdata/config.local.json` (gitignored) and fill in the required parameters. CLI flags override values from the JSON file. When required settings (`lib_name`, `p12_path`, `password_file`) are not provided, integration tests are skipped automatically.

| JSON Parameter | Type | CLI Override | Description |
|:---------------|:-----|:-------------|:------------|
| `lib_name` | `string` | `-lib` | Required. Path or soname of the `KalkanCrypt` shared library. |
| `p12_path` | `string` | `-p12` | Required. Path to the primary PKCS#12 keystore file. |
| `password_file` | `string` | `-pass-file` | Required. Path to the file containing the primary PKCS#12 password. |
| `cert_file` | `string` | `-cert` | Optional. Path to a test X.509 certificate file. When empty or absent, tests automatically extract the signer PEM certificate from a CMS/XML signature. |
| `p12_path_2` | `string` | — | Optional. Path to a second PKCS#12 keystore for dual-signer CMS co-signing (`TestVerifyDataByCertIDMultiSign`). Skipped when unset. |
| `password_file_2` | `string` | — | Optional. Path to the password file for `p12_path_2`. Both `p12_path_2` and `password_file_2` are required to run the multi-sign test. |
| `ca_certs` | `[]object` | — | Optional. List of CA and intermediate certificates loaded before tests. Each entry has `{"path": "<file>", "type": "ca" \| "intermediate"}`. Missing files are logged and skipped. |
| `use_prod` | `bool` | `-prod` | Optional. Use production NCA RK OCSP/TSP endpoints (`ProdOpts`) instead of test endpoints (`TestOpts`). |
| `network` | `bool` | `-network` | Optional. Enable live OCSP and TSA network tests (`TestValidateCert`, `TestGetTimeFromSign`). |
| `stress` | `bool` | `-stress` | Optional. Enable CMS/XML memory-leak stress tests (`TestMemLeak`). |
| `hw_token` | `bool` | `-hw-token` | Optional. Enable hardware token storage probing tests (`TestGetToken`). |

To load a config from a custom path, pass `-config <path>` to `go test ./tests`.

##### Running Tests #####

Run unit tests only (no `libkalkancryptwr` or `.p12` required):

```sh
go test -v -race -count=1 . ./jwt
```

Run all unit and offline integration tests across the module:

```sh
go test -v -race -count=1 ./...
```

Run integration tests with custom flags (custom flags are defined in `./tests`, so pass them only when targeting `./tests`):

```sh
# Offline integration suite
go test -v -race -count=1 ./tests

# Include live OCSP and TSA network checks
go test -v -race -count=1 ./tests -network

# Full integration suite (live OCSP/TSA + memory-leak stress test)
go test -v -race -count=1 ./tests -network -stress

# Run against production OCSP/TSP endpoints or with a connected hardware token
go test -v -race -count=1 ./tests -network -prod
go test -v -race -count=1 ./tests -hw-token
```

Run benchmarks:

```sh
go test -run='^$' -bench=. -benchmem ./tests
```

On FreeBSD, disable ASLR when running Go's race detector:

```sh
proccontrol -m aslr -s disable go test -v -race -count=1 . ./jwt
proccontrol -m aslr -s disable go test -v -race -count=1 ./tests -network -stress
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