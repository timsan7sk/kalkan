#include "bridge.h"
#include "KalkanCrypt.h"

#define KC_ERR_NOT_INIT ((unsigned long)(KCR_LIBRARYNOTINITIALIZED))

#define CHECK_KC_FUNC(fn) \
	do { \
		if (kc_funcs == NULL || kc_funcs->fn == NULL) { \
			return KC_ERR_NOT_INIT; \
		} \
	} while (0)

void kc_set_function_list(void *sym) {
	if (sym == NULL) {
		kc_funcs = NULL;
		return;
	}
	void (*get_list)(stKCFunctionsType **) = (void (*)(stKCFunctionsType **))sym;
	get_list(&kc_funcs);
}

void kc_reset_function_list(void) {
	kc_funcs = NULL;
}

void kc_secure_zero(void *ptr, size_t len) {
	if (ptr == NULL || len == 0) {
		return;
	}
	volatile unsigned char *p = (volatile unsigned char *)ptr;
	while (len--) {
		*p++ = 0;
	}
}

unsigned long kc_init(void) {
	CHECK_KC_FUNC(KC_Init);
	return kc_funcs->KC_Init();
}

void kc_finalize(void) {
	if (kc_funcs != NULL && kc_funcs->KC_Finalize != NULL) {
		kc_funcs->KC_Finalize();
	}
}

void kc_xml_finalize(void) {
	if (kc_funcs != NULL && kc_funcs->KC_XMLFinalize != NULL) {
		kc_funcs->KC_XMLFinalize();
	}
}

unsigned long kc_get_tokens(unsigned long storage, char *tokens, unsigned long *tk_count) {
	CHECK_KC_FUNC(KC_GetTokens);
	return kc_funcs->KC_GetTokens(storage, tokens, tk_count);
}

unsigned long kc_get_certificates_list(char *certificates, unsigned long *cert_count) {
	CHECK_KC_FUNC(KC_GetCertificatesList);
	return kc_funcs->KC_GetCertificatesList(certificates, cert_count);
}

unsigned long kc_load_key_store(int storage, char *password, int passLen, char *container, int containerLen, char *alias) {
	CHECK_KC_FUNC(KC_LoadKeyStore);
	return kc_funcs->KC_LoadKeyStore(storage, password, passLen, container, containerLen, alias);
}

unsigned long kc_x509_load_cert_from_file(char *certPath, int certType) {
	CHECK_KC_FUNC(X509LoadCertificateFromFile);
	return kc_funcs->X509LoadCertificateFromFile(certPath, certType);
}

unsigned long kc_x509_load_cert_from_buffer(unsigned char *inCert, int certLength, int flag) {
	CHECK_KC_FUNC(X509LoadCertificateFromBuffer);
	return kc_funcs->X509LoadCertificateFromBuffer(inCert, certLength, flag);
}

unsigned long kc_x509_export_cert_from_store(char *alias, int flag, char *outCert, int *outCertLength) {
	CHECK_KC_FUNC(X509ExportCertificateFromStore);
	return kc_funcs->X509ExportCertificateFromStore(alias, flag, outCert, outCertLength);
}

unsigned long kc_x509_cert_get_info(char *inCert, int inCertLength, int propId, unsigned char *outData, int *outDataLength) {
	CHECK_KC_FUNC(X509CertificateGetInfo);
	return kc_funcs->X509CertificateGetInfo(inCert, inCertLength, propId, outData, outDataLength);
}

unsigned long kc_x509_validate_cert(char *inCert, int inCertLength, int validType, char *validPath, long long checkTime, char *outInfo, int *outInfoLength, int flags, char *getOCSPResponse, int *getOCSPResponseLength) {
	CHECK_KC_FUNC(X509ValidateCertificate);
	return kc_funcs->X509ValidateCertificate(inCert, inCertLength, validType, validPath, checkTime, outInfo, outInfoLength, flags, getOCSPResponse, getOCSPResponseLength);
}

unsigned long kc_hash_data(char *algorithm, int flags, char *inData, int inDataLength, unsigned char *outData, int *outDataLength) {
	CHECK_KC_FUNC(HashData);
	return kc_funcs->HashData(algorithm, flags, inData, inDataLength, outData, outDataLength);
}

unsigned long kc_sign_hash(char *alias, int flags, char *inHash, int inHashLength, unsigned char *outSign, int *outSignLength) {
	CHECK_KC_FUNC(SignHash);
	return kc_funcs->SignHash(alias, flags, inHash, inHashLength, outSign, outSignLength);
}

unsigned long kc_sign_data(char *alias, int flags, char *inData, int inDataLength, unsigned char *inSign, int inSignLen, unsigned char *outSign, int *outSignLength) {
	CHECK_KC_FUNC(SignData);
	return kc_funcs->SignData(alias, flags, inData, inDataLength, inSign, inSignLen, outSign, outSignLength);
}

unsigned long kc_sign_xml(char *alias, int flags, char *inData, int inDataLength, unsigned char *outSign, int *outSignLength, char *signNodeId, char *parentSignNode, char *parentNameSpace) {
	CHECK_KC_FUNC(SignXML);
	return kc_funcs->SignXML(alias, flags, inData, inDataLength, outSign, outSignLength, signNodeId, parentSignNode, parentNameSpace);
}

unsigned long kc_sign_wsse(char *alias, unsigned long flags, char *inData, int inDataLength, unsigned char *outSign, int *outSignLength, char *signNodeId) {
	CHECK_KC_FUNC(SignWSSE);
	return kc_funcs->SignWSSE(alias, flags, inData, inDataLength, outSign, outSignLength, signNodeId);
}

unsigned long kc_verify_data(char *alias, int flags, char *inData, int inDataLength, unsigned char *inoutSign, int inoutSignLength, char *outData, int *outDataLen, char *outVerifyInfo, int *outVerifyInfoLen, int inCertID, char *outCert, int *outCertLength) {
	CHECK_KC_FUNC(VerifyData);
	return kc_funcs->VerifyData(alias, flags, inData, inDataLength, inoutSign, inoutSignLength, outData, outDataLen, outVerifyInfo, outVerifyInfoLen, inCertID, outCert, outCertLength);
}

unsigned long kc_verify_xml(char *alias, int flags, char *inData, int inDataLength, char *outVerifyInfo, int *outVerifyInfoLen) {
	CHECK_KC_FUNC(VerifyXML);
	return kc_funcs->VerifyXML(alias, flags, inData, inDataLength, outVerifyInfo, outVerifyInfoLen);
}

unsigned long kc_get_cert_from_xml(const char *inXML, int inXMLLength, int inSignID, char *outCert, int *outCertLength) {
	CHECK_KC_FUNC(KC_getCertFromXML);
	return kc_funcs->KC_getCertFromXML(inXML, inXMLLength, inSignID, outCert, outCertLength);
}

unsigned long kc_get_sig_alg_from_xml(const char *xml_in, int xml_in_size, char *retSigAlg, int *retLen) {
	CHECK_KC_FUNC(KC_getSigAlgFromXML);
	return kc_funcs->KC_getSigAlgFromXML(xml_in, xml_in_size, retSigAlg, retLen);
}

unsigned long kc_get_cert_from_cms(char *inCMS, int inCMSLen, int inSignId, int flags, char *outCert, int *outCertLength) {
	CHECK_KC_FUNC(KC_GetCertFromCMS);
	return kc_funcs->KC_GetCertFromCMS(inCMS, inCMSLen, inSignId, flags, outCert, outCertLength);
}

unsigned long kc_get_time_from_sig(char *inData, int inDataLength, int flags, int inSigId, time_t *outDateTime) {
	CHECK_KC_FUNC(KC_GetTimeFromSig);
	return kc_funcs->KC_GetTimeFromSig(inData, inDataLength, flags, inSigId, outDateTime);
}

unsigned long kc_get_last_error(void) {
	CHECK_KC_FUNC(KC_GetLastError);
	return kc_funcs->KC_GetLastError();
}

unsigned long kc_get_last_error_string(char *errorString, int *bufSize) {
	if (kc_funcs == NULL || kc_funcs->KC_GetLastErrorString == NULL) {
		if (bufSize != NULL) {
			*bufSize = 0;
		}
		return KC_ERR_NOT_INIT;
	}
	return kc_funcs->KC_GetLastErrorString(errorString, bufSize);
}

void kc_tsa_set_url(char *tsaurl) {
	if (kc_funcs != NULL && kc_funcs->KC_TSASetUrl != NULL) {
		kc_funcs->KC_TSASetUrl(tsaurl);
	}
}

unsigned long kc_set_proxy(int flags, char *inProxyAddr, char *inProxyPort, char *inUser, char *inPass) {
	CHECK_KC_FUNC(KC_SetProxy);
	return kc_funcs->KC_SetProxy(flags, inProxyAddr, inProxyPort, inUser, inPass);
}