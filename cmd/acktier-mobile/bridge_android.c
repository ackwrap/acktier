//go:build android

#include <jni.h>
#include <stdlib.h>
#include <string.h>

extern char *AckTierRequest(void *data, int size);

JNIEXPORT jbyteArray JNICALL
Java_com_ackwrap_acktier_1app_MobileCore_request(JNIEnv *env, jobject instance,
                                               jbyteArray request) {
    (void)instance;
    jsize size = (*env)->GetArrayLength(env, request);
    if (size <= 0 || size > 32 * 1024) {
        return NULL;
    }
    jbyte *data = (*env)->GetByteArrayElements(env, request, NULL);
    if (data == NULL) {
        return NULL;
    }
    char *reply = AckTierRequest(data, size);
    (*env)->ReleaseByteArrayElements(env, request, data, JNI_ABORT);
    jsize length = (jsize)strlen(reply);
    jbyteArray response = (*env)->NewByteArray(env, length);
    if (response != NULL) {
        (*env)->SetByteArrayRegion(env, response, 0, length, (const jbyte *)reply);
    }
    free(reply);
    return response;
}
