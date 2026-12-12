#pragma once
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <stdio.h>
#include <openssl/ecdsa.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <vector>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <ctime>
#if defined(_MSC_VER)
#pragma warning(disable: 4996)
#endif
class ECC
{
private:
	static void openssl_error();
public:
	static unsigned char* export_public_key(EVP_PKEY* pkey, size_t* pubkey_len);
	static EVP_PKEY* import_public_key(const unsigned char* pubkey, size_t pubkey_len);
	static EC_KEY* load_ec_public_key_from_pem(const std::string& pem_string);
	static EC_KEY* load_ec_private_key_from_pem(const std::string& pem_string);
	static EVP_PKEY* GetECPair(std::string* EC_PUBLIC, std::string* EC_PRIVATE);
	static unsigned char* derive_shared_secret(EVP_PKEY* own_privkey, EVP_PKEY* peer_pubkey, size_t* secret_len);

	//  非致命版本（握手包路径专用）
	// 对端公钥来自**不可信**的 ServerToClientHandshake 载荷。旧路径上任何 OpenSSL
	// 失败都会走到 openssl_error()，而它的实现是 exit(EXIT_FAILURE) ——
	// 于是「一个结构畸形的握手包」就能远程终止客户端进程（且从日志上看是"突然退出"）。
	// 下面两个接口把失败改成返回 false / nullptr，由调用方决定丢弃这个包。
	// 成功时 out 是完整的共享密钥；不再返回裸 malloc 指针（旧接口的返回值从未被 free，
	// 每个连接泄漏一次）。
	static bool derive_shared_secret_safe(EVP_PKEY* own_privkey,
	                                      EVP_PKEY* peer_pubkey,
	                                      std::vector<unsigned char>& out);

	// 把 EC_KEY 包成 EVP_PKEY。成功时**接管** ec_key 的所有权（随 EVP_PKEY 一起释放）；
	// 失败时释放 ec_key 并返回 nullptr。
	static EVP_PKEY* wrap_ec_public_key_safe(EC_KEY* ec_key);
};

