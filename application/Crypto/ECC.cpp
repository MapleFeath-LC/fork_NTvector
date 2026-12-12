#include "ECC.h"
#include "Logger.h"
// ⚠ 必须显式包含：本 TU 用 memcpy，而 ECC.h 只带 openssl 头与 <vector>/<iostream>/...
// （无 <cstring>）。此前靠 <iostream> 在 libstdc++ 下的传递链成立，换 libc++/clang
// （Android/Termux）即失效。与 Crypto/BinaryWriter.h:3 的既有做法对齐。
#include <cstring>


void ECC::openssl_error() {
    LOG(LOG_ERROR, "[ECC] OpenSSL error occurred!");
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

// 导出公钥为字节串
unsigned char* ECC::export_public_key(EVP_PKEY* pkey, size_t* pubkey_len) {
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) openssl_error();

    if (PEM_write_bio_PUBKEY(bio, pkey) <= 0) {
        BIO_free(bio);
        openssl_error();
    }

    // S41：bptr 原先是未初始化的栈变量，BIO_get_mem_ptr 的返回值也没检查 ——
    // BIO 处于异常状态时解引用野指针。现在先置空并检查返回值与字段。
    BUF_MEM* bptr = nullptr;
    if (BIO_get_mem_ptr(bio, &bptr) <= 0 || !bptr) {
        BIO_free(bio);
        openssl_error();
    }
    if (!bptr->data || bptr->length == 0) {
        BIO_free(bio);
        openssl_error();
    }
    unsigned char* pubkey = (unsigned char*)malloc(bptr->length);
    if (!pubkey) {
        BIO_free(bio);
        openssl_error();
    }

    memcpy(pubkey, bptr->data, bptr->length);
    *pubkey_len = bptr->length;
    BIO_free(bio);

    return pubkey;
}

// 从字节串导入公钥
EVP_PKEY* ECC::import_public_key(const unsigned char* pubkey, size_t pubkey_len) {
    BIO* bio = BIO_new_mem_buf(pubkey, (int)pubkey_len);
    if (!bio) openssl_error();

    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    if (!pkey) {
        BIO_free(bio);
        openssl_error();
    }

    BIO_free(bio);
    return pkey;
}

EVP_PKEY* ECC::GetECPair(std::string* EC_PUBLIC, std::string* EC_PRIVATE) {
    LOG(LOG_INFO, "[ECC] Generating EC key pair (secp384r1)");

    // 创建 secp384r1 椭圆曲线密钥
    EC_KEY* ec_key = EC_KEY_new_by_curve_name(NID_secp384r1);
    if (!ec_key) {
        LOG(LOG_ERROR, "[ECC] Failed to create EC_KEY structure");
        openssl_error();
        return NULL;
    }

    // 生成密钥对
    if (EC_KEY_generate_key(ec_key) != 1) {
        LOG(LOG_ERROR, "[ECC] Failed to generate EC key pair");
        openssl_error();
        return NULL;
    }
    LOG(LOG_INFO, "[ECC] EC key pair generated successfully");

    // 创建 EVP_PKEY 结构体，把 EC_KEY 关联进来
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (!pkey) {
        openssl_error();
        return NULL;
    }

    if (EVP_PKEY_assign_EC_KEY(pkey, ec_key) != 1) {
        openssl_error();
        return NULL;
    }

    // 创建 BIO 内存缓冲区输出密钥
    BIO* bio_private = BIO_new(BIO_s_mem());
    BIO* bio_public = BIO_new(BIO_s_mem());

    if (!bio_private || !bio_public) {
        openssl_error();
        return NULL;
    }

    // 以 PKCS#8 格式写出私钥
    if (PEM_write_bio_PrivateKey(bio_private, pkey, NULL, NULL, 0, NULL, NULL) != 1) {
        openssl_error();
        return NULL;
    }

    // 以 PKCS#8 格式写出公钥
    if (PEM_write_bio_PUBKEY(bio_public, pkey) != 1) {
        openssl_error();
        return NULL;
    }

    // 获取输出数据指针
    char* private_key_data;
    long private_key_len = BIO_get_mem_data(bio_private, &private_key_data);

    char* public_key_data;
    long public_key_len = BIO_get_mem_data(bio_public, &public_key_data);

    EC_PRIVATE->assign(private_key_data, private_key_len);
    EC_PUBLIC->assign(public_key_data, public_key_len);
    // 释放资源
    BIO_free(bio_private);
    BIO_free(bio_public);
    //EVP_PKEY_free(pkey); // 会连带释放 ec_key
    return pkey;

}


// 执行ECDH密钥协商，返回成功的密钥
unsigned char* ECC::derive_shared_secret(EVP_PKEY* own_privkey, EVP_PKEY* peer_pubkey, size_t* secret_len) {
    LOG(LOG_NETWORK, "[ECC] Deriving shared secret via ECDH");
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own_privkey, NULL);
    if (!ctx) {
        LOG(LOG_ERROR, "[ECC] Failed to create PKEY context for ECDH");
        openssl_error();
    }

    if (EVP_PKEY_derive_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        openssl_error();
    }

    if (EVP_PKEY_derive_set_peer(ctx, peer_pubkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        openssl_error();
    }

    // 先获取共享密钥长度
    size_t len;
    if (EVP_PKEY_derive(ctx, NULL, &len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        openssl_error();
    }

    unsigned char* secret = (unsigned char*)malloc(len);
    if (!secret) {
        EVP_PKEY_CTX_free(ctx);
        openssl_error();
    }

    if (EVP_PKEY_derive(ctx, secret, &len) <= 0) {
        free(secret);
        EVP_PKEY_CTX_free(ctx);
        openssl_error();
    }

    *secret_len = len;
    LOG(LOG_NETWORK, "[ECC] Shared secret derived successfully, length: ", len);
    EVP_PKEY_CTX_free(ctx);
    return secret;
}

// 从 PEM 字符串加载 EC 私钥
EC_KEY* ECC::load_ec_private_key_from_pem(const std::string& pem_string) {
    BIO* bio = BIO_new_mem_buf(pem_string.data(), (int)pem_string.size());
    if (!bio) {
        std::cerr << "Error creating BIO" << std::endl;
        return nullptr;
    }

    EC_KEY* ec_key = PEM_read_bio_ECPrivateKey(bio, nullptr, nullptr, nullptr);
    if (!ec_key) {
        std::cerr << "Error reading EC private key: " << ERR_error_string(ERR_get_error(), nullptr) << std::endl;
    }

    BIO_free(bio);
    return ec_key;
}

// 从 PEM 字符串加载 EC 公钥
EC_KEY* ECC::load_ec_public_key_from_pem(const std::string& pem_string) {
    BIO* bio = BIO_new_mem_buf(pem_string.data(), (int)pem_string.size());
    if (!bio) {
        std::cerr << "Error creating BIO" << std::endl;
        return nullptr;
    }

    EC_KEY* ec_key = PEM_read_bio_EC_PUBKEY(bio, nullptr, nullptr, nullptr);
    if (!ec_key) {
        std::cerr << "Error reading EC public key: " << ERR_error_string(ERR_get_error(), nullptr) << std::endl;
    }

    BIO_free(bio);
    return ec_key;
}

// 把 EC_KEY 包成 EVP_PKEY（非致命）。成功时接管 ec_key 所有权，失败时释放它。
EVP_PKEY* ECC::wrap_ec_public_key_safe(EC_KEY* ec_key) {
    if (!ec_key) {
        LOG(LOG_ERROR, "[ECC] wrap_ec_public_key_safe: null EC_KEY");
        return nullptr;
    }
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (!pkey) {
        LOG(LOG_ERROR, "[ECC] wrap_ec_public_key_safe: EVP_PKEY_new failed");
        EC_KEY_free(ec_key);
        return nullptr;
    }
    // EVP_PKEY_assign_EC_KEY 成功即接管 ec_key 所有权（随 EVP_PKEY_free 释放）。
    if (EVP_PKEY_assign_EC_KEY(pkey, ec_key) != 1) {
        LOG(LOG_ERROR, "[ECC] wrap_ec_public_key_safe: EVP_PKEY_assign_EC_KEY failed");
        EVP_PKEY_free(pkey);
        EC_KEY_free(ec_key);
        return nullptr;
    }
    return pkey;
}

// 非致命的 ECDH：任何一步失败都返回 false（记录 OpenSSL 错误），
// 绝不调用 openssl_error() 终止进程。对端公钥来自不可信握手包时只能用这个。
bool ECC::derive_shared_secret_safe(EVP_PKEY* own_privkey,
                                    EVP_PKEY* peer_pubkey,
                                    std::vector<unsigned char>& out) {
    out.clear();
    if (!own_privkey || !peer_pubkey) {
        LOG(LOG_ERROR, "[ECC] derive_shared_secret_safe: null key");
        return false;
    }

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own_privkey, NULL);
    if (!ctx) {
        LOG(LOG_ERROR, "[ECC] derive_shared_secret_safe: EVP_PKEY_CTX_new failed");
        return false;
    }

    if (EVP_PKEY_derive_init(ctx) <= 0) {
        LOG(LOG_ERROR, "[ECC] derive_shared_secret_safe: derive_init failed");
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    if (EVP_PKEY_derive_set_peer(ctx, peer_pubkey) <= 0) {
        LOG(LOG_ERROR, "[ECC] derive_shared_secret_safe: derive_set_peer failed "
            "(peer key rejected - malformed handshake?)");
        ERR_print_errors_fp(stderr);
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    size_t len = 0;
    if (EVP_PKEY_derive(ctx, NULL, &len) <= 0 || len == 0) {
        LOG(LOG_ERROR, "[ECC] derive_shared_secret_safe: cannot determine secret length");
        ERR_print_errors_fp(stderr);
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    out.resize(len);
    if (EVP_PKEY_derive(ctx, out.data(), &len) <= 0) {
        LOG(LOG_ERROR, "[ECC] derive_shared_secret_safe: derive failed");
        ERR_print_errors_fp(stderr);
        out.clear();
        EVP_PKEY_CTX_free(ctx);
        return false;
    }

    EVP_PKEY_CTX_free(ctx);
    out.resize(len);
    LOG(LOG_NETWORK, "[ECC] Shared secret derived, length: ", len);
    return true;
}
