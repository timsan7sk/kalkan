package kalkan

// Flag defines KalkanCrypt operation bitflags.
type Flag int

const (
	FlagSignDraft       Flag = 0x00000001         // Draft signature.
	FlagSignCMS         Flag = 0x00000002         // CMS signature format.
	FlagInPEM           Flag = 0x00000004         // Input data in PEM format.
	FlagInDER           Flag = 0x00000008         // Input data in DER encoding.
	FlagInBase64        Flag = 0x00000010         // Input data in Base64 encoding.
	FlagExInBase64      Flag = 0x00000020         // Extra input data in Base64 encoding.
	FlagDetachedSign    Flag = 0x00000040         // Detached signature.
	FlagAttachCert      Flag = 0x00000080         // Attach certificate to signature.
	FlagWithTimestamp   Flag = 0x00000100         // Add TSA timestamp to signature.
	FlagOutPEM          Flag = 0x00000200         // Output data in PEM format.
	FlagOutDER          Flag = 0x00000400         // Output data in DER encoding.
	FlagOutBase64       Flag = 0x00000800         // Output data in Base64 encoding.
	FlagProxyOff        Flag = 0x00001000         // Disable proxy server usage.
	FlagProxyOn         Flag = 0x00002000         // Enable proxy server usage.
	FlagProxyAuth       Flag = 0x00004000         // Proxy requires authentication.
	FlagInFile          Flag = 0x00008000         // Input/output parameters contain file paths.
	FlagNoCheckCertTime Flag = 0x00010000         // Skip certificate expiration check in chain validation.
	FlagHashSHA256      Flag = 0x00020000         // SHA-256 hashing algorithm.
	FlagHashGOST95      Flag = 0x00040000         // GOST 34311-95 hashing algorithm.
	FlagGetOCSPResponse Flag = 0x00080000         // Request raw OCSP response.
	FlagHashGOST15_256  Flag = 0x00100000         // GOST 34311-2015 (256-bit) hashing algorithm.
	FlagHashGOST15_512  Flag = 0x00200000         // GOST 34311-2015 (512-bit) hashing algorithm.
	FlagHashGOST15      Flag = FlagHashGOST15_512 // Deprecated: use FlagHashGOST15_256 or FlagHashGOST15_512.
	FlagVrfOCSPResponse Flag = 0x00400000         // Verify OCSP response.
	FlagHashSHA1        Flag = 0x00800000         // SHA-1 hashing algorithm.

	// XML canonicalization flags (KalkanCrypt.h).
	FlagXMLInclC14N           Flag = 0x01000001
	FlagXMLInclC14NComment    Flag = 0x01000002
	FlagXMLInclC14N11         Flag = 0x01000004
	FlagXMLInclC14N11Comment  Flag = 0x01000008
	FlagXMLExclC14N           Flag = 0x01000010
	FlagXMLExclC14NComment    Flag = 0x01000020
	FlagXMLCInclC14N          Flag = 0x01000040
	FlagXMLCInclC14NComment   Flag = 0x01000080
	FlagXMLCInclC14N11        Flag = 0x01000100
	FlagXMLCInclC14N11Comment Flag = 0x01000200
	FlagXMLCExclC14N          Flag = 0x01000400
	FlagXMLCExclC14NComment   Flag = 0x01000800
)
