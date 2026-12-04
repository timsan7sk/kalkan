#ifndef KALKAN_BRIDGE_H
#define KALKAN_BRIDGE_H

#include <stddef.h>
#include <time.h>

void kc_set_function_list(void *sym);
void kc_reset_function_list(void);
void kc_secure_zero(void *ptr, size_t len);

unsigned long kc_init(void);
void kc_finalize(void);
void kc_xml_finalize(void);

unsigned long kc_get_tokens(unsigned long storage, char *tokens, unsigned long *tk_count);
unsigned long kc_get_certificates_list(char *certificates, unsigned long *cert_count);
unsigned long kc_load_key_store(int storage, char *password, int passLen, char *container, int containerLen, char *alias);

unsigned long kc_x509_load_cert_from_file(char *certPath, int certType);
unsigned long kc_x509_load_cert_from_buffer(unsigned char *inCert, int certLength, int flag);
unsigned long kc_x509_export_cert_from_store(char *alias, int flag, char *outCert, int *outCertLength);
unsigned long kc_x509_cert_get_info(char *inCert, int inCertLength, int propId, unsigned char *outData, int *outDataLength);
unsigned long kc_x509_validate_cert(char *inCert, int inCertLength, int validType, char *validPath, long long checkTime, char *outInfo, int *outInfoLength, int flags, char *getOCSPResponse, int *getOCSPResponseLength);

unsigned long kc_hash_data(char *algorithm, int flags, char *inData, int inDataLength, unsigned char *outData, int *outDataLength);
unsigned long kc_sign_hash(char *alias, int flags, char *inHash, int inHashLength, unsigned char *outSign, int *outSignLength);
unsigned long kc_sign_data(char *alias, int flags, char *inData, int inDataLength, unsigned char *inSign, int inSignLen, unsigned char *outSign, int *outSignLength);
unsigned long kc_sign_xml(char *alias, int flags, char *inData, int inDataLength, unsigned char *outSign, int *outSignLength, char *signNodeId, char *parentSignNode, char *parentNameSpace);
unsigned long kc_sign_wsse(char *alias, unsigned long flags, char *inData, int inDataLength, unsigned char *outSign, int *outSignLength, char *signNodeId);

unsigned long kc_verify_data(char *alias, int flags, char *inData, int inDataLength, unsigned char *inoutSign, int inoutSignLength, char *outData, int *outDataLen, char *outVerifyInfo, int *outVerifyInfoLen, int inCertID, char *outCert, int *outCertLength);
unsigned long kc_verify_xml(char *alias, int flags, char *inData, int inDataLength, char *outVerifyInfo, int *outVerifyInfoLen);

unsigned long kc_get_cert_from_xml(const char *inXML, int inXMLLength, int inSignID, char *outCert, int *outCertLength);
unsigned long kc_get_sig_alg_from_xml(const char *xml_in, int xml_in_size, char *retSigAlg, int *retLen);
unsigned long kc_get_cert_from_cms(char *inCMS, int inCMSLen, int inSignId, int flags, char *outCert, int *outCertLength);
unsigned long kc_get_time_from_sig(char *inData, int inDataLength, int flags, int inSigId, time_t *outDateTime);

unsigned long kc_get_last_error(void);
unsigned long kc_get_last_error_string(char *errorString, int *bufSize);
void kc_tsa_set_url(char *tsaurl);
unsigned long kc_set_proxy(int flags, char *inProxyAddr, char *inProxyPort, char *inUser, char *inPass);

#endif