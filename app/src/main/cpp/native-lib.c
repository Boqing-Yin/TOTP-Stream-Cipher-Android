#include <jni.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include <stdio.h>
#include <android/log.h>

#define TAG "NativeCrypto"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__)

const char* MAGIC_HEADER = "OK:";
const int HEADER_LEN = 3;

// --- 字符串哈希算法 (DJB2) ---
unsigned long generate_key_hash(const char *str) {
    unsigned long hash = 5381;
    int c;
    while ((c = *str++)) {
        hash = ((hash << 5) + hash) + c;
    }
    return hash;
}

// --- Hex 解码 ---
unsigned char* from_hex(const char* hex_str, int* out_len) {
    if (hex_str == NULL) return NULL;
    int len = strlen(hex_str);
    if (len == 0 || len % 2 != 0) return NULL;
    int byte_len = len / 2;
    *out_len = byte_len;
    unsigned char* bytes = (unsigned char*)malloc(byte_len);
    if (bytes == NULL) return NULL;
    for (int i = 0; i < byte_len; i++) {
        char buf[3] = {hex_str[i * 2], hex_str[i * 2 + 1], '\0'};
        char* endptr;
        bytes[i] = (unsigned char)strtol(buf, &endptr, 16);
        if (*endptr != '\0') { free(bytes); return NULL; }
    }
    return bytes;
}

// --- Hex 编码 ---
char* to_hex(const unsigned char* data, int len) {
    char* hex_str = (char*)malloc(len * 2 + 1);
    if (hex_str == NULL) return NULL;
    const char hex_chars[] = "0123456789ABCDEF";
    for (int i = 0; i < len; i++) {
        hex_str[i * 2] = hex_chars[(data[i] >> 4) & 0x0F];
        hex_str[i * 2 + 1] = hex_chars[data[i] & 0x0F];
    }
    hex_str[len * 2] = '\0';
    return hex_str;
}

// 尝试用指定的 seed 解密 raw_data，如果解密出的头是 "OK:" 则返回明文，否则返回 NULL
char* try_decrypt_with_seed(unsigned char* raw_data, int data_len, unsigned int seed) {
    // 1. 设置随机种子
    srand(seed);

    // 2. 申请缓冲区
    unsigned char* buffer = (unsigned char*)malloc(data_len + 1);
    if (!buffer) return NULL;

    // 3. 异或运算
    for (int i = 0; i < data_len; i++) {
        char key_byte = (char)(rand() % 256);
        buffer[i] = raw_data[i] ^ key_byte;
    }
    buffer[data_len] = '\0';

    // 4. 校验文件头 "OK:"
    if (data_len >= HEADER_LEN && strncmp((char*)buffer, MAGIC_HEADER, HEADER_LEN) == 0) {
        // 校验成功！复制正文部分 (跳过 "OK:")
        char* result = strdup((char*)(buffer + HEADER_LEN));
        free(buffer);
        return result;
    }

    // 校验失败
    free(buffer);
    return NULL;
}

// --- 主处理逻辑 ---
char* process_totp_stream(const char* input, const char* keyword, int mode) {
    // 1. 获取基准时间因子
    time_t timer;
    time(&timer);
    long current_time_step = timer / 30;

    // 2. 获取关键词因子
    unsigned long key_factor = generate_key_hash(keyword);

    // ---------------- 加密逻辑 (Mode 1) ----------------
    // 加密只使用“当前”时间，不考虑模糊窗口
    if (mode == 1) {
        // 计算当前种子
        unsigned int seed = (unsigned int)(current_time_step + key_factor);
        srand(seed);

        int input_len = strlen(input);
        int data_len = HEADER_LEN + input_len;

        unsigned char* raw_data = (unsigned char*)malloc(data_len + 1);
        if (!raw_data) return NULL;

        // 拼接头部 "OK:" + 明文
        memcpy(raw_data, MAGIC_HEADER, HEADER_LEN);
        memcpy(raw_data + HEADER_LEN, input, input_len);
        raw_data[data_len] = '\0';

        unsigned char* buffer = (unsigned char*)malloc(data_len + 1);
        if (!buffer) { free(raw_data); return NULL; }

        for (int i = 0; i < data_len; i++) {
            char key_byte = (char)(rand() % 256);
            buffer[i] = raw_data[i] ^ key_byte;
        }
        buffer[data_len] = '\0';

        char* result = to_hex(buffer, data_len);

        free(raw_data);
        free(buffer);
        return result;
    }

        // ---------------- 解密逻辑 (Mode 0) ----------------
        // 解密需要尝试：当前、前一个、后一个 时间窗口
    else {
        // 1. 先把 Hex 转回二进制 (只做一次)
        int data_len = 0;
        unsigned char* raw_data = from_hex(input, &data_len);
        if (raw_data == NULL) return NULL;

        char* final_result = NULL;

        // 2. 定义我们要尝试的时间偏移量
        // 顺序：0(当前) -> -1(上个周期，最常见延迟) -> 1(下个周期，对方时钟快了)
        int offsets[] = {0, -1, 1};

        for (int i = 0; i < 3; i++) {
            long test_time_step = current_time_step + offsets[i];
            unsigned int seed = (unsigned int)(test_time_step + key_factor);

            // 尝试解密
            final_result = try_decrypt_with_seed(raw_data, data_len, seed);

            if (final_result != NULL) {
                // 成功解密！记录日志方便调试 (可选)
                // LOGD("Decryption success at offset: %d", offsets[i]);
                break; // 跳出循环
            }
        }

        // 3. 释放原始二进制数据
        free(raw_data);

        // 4. 如果所有尝试都失败，返回错误标记
        if (final_result == NULL) {
            return strdup("ERROR_EXPIRED");
        }

        return final_result;
    }
}


JNIEXPORT jstring JNICALL
Java_com_example_speaker_MainActivity_encryptNative(JNIEnv *env, jobject thiz, jstring text, jstring keyword) {
    if (text == NULL || keyword == NULL) return (*env)->NewStringUTF(env, "");

    const char *native_text = (*env)->GetStringUTFChars(env, text, 0);
    const char *native_key = (*env)->GetStringUTFChars(env, keyword, 0);

    char* result_str = process_totp_stream(native_text, native_key, 1);

    (*env)->ReleaseStringUTFChars(env, text, native_text);
    (*env)->ReleaseStringUTFChars(env, keyword, native_key);

    jstring result = result_str ? (*env)->NewStringUTF(env, result_str) : (*env)->NewStringUTF(env, "Error");
    if (result_str) free(result_str);
    return result;
}

JNIEXPORT jstring JNICALL
Java_com_example_speaker_MainActivity_decryptNative(JNIEnv *env, jobject thiz, jstring text, jstring keyword) {
    if (text == NULL || keyword == NULL) return (*env)->NewStringUTF(env, "");

    const char *native_text = (*env)->GetStringUTFChars(env, text, 0);
    const char *native_key = (*env)->GetStringUTFChars(env, keyword, 0);

    char* result_str = process_totp_stream(native_text, native_key, 0);

    (*env)->ReleaseStringUTFChars(env, text, native_text);
    (*env)->ReleaseStringUTFChars(env, keyword, native_key);

    if (result_str == NULL) return (*env)->NewStringUTF(env, "ERROR_INVALID_FORMAT");

    jstring result = (*env)->NewStringUTF(env, result_str);
    free(result_str);
    return result;
}