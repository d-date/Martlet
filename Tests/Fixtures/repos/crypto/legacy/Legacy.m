#import <CommonCrypto/CommonDigest.h>

void legacyDigest(const void *data, CC_LONG length, unsigned char *out) {
    CC_SHA1(data, length, out);
}
