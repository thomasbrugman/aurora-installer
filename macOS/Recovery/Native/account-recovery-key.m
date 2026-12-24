#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <string.h>
#import <uuid/uuid.h>

#include "account-command.h"

typedef int (*ACMContextCreateWithFlagsFn)(void **context, uint32_t flags);
typedef int (*ACMCredentialCreateFn)(uint32_t type, void **credential);
typedef int (*ACMCredentialSetPropertyFn)(
    void *credential, uint32_t property, const void *value, size_t length);
typedef int (*ACMContextAddCredentialWithScopeFn)(
    void *context, void *credential, uint32_t scope);
typedef int (*ACMContextGetExternalFormFn)(
    void *context, void (^callback)(const void *bytes, uint32_t length));
typedef int (*ACMContextDeleteFn)(void *context, int destroy);
typedef void (*ACMCredentialDeleteFn)(void *credential);
typedef void (*APFSVolumeGeneratePersonalRecoveryKeyFn)(void);
typedef int (*APFSVolumeAddUnlockRecordsWithOptionsFn)(
    const char *device, const uuid_t user_uuid, CFDataRef auth_passdata,
    CFDictionaryRef new_records, uint32_t options);

static const char *const kPersonalRecoveryUUID = "EBC6C064-0000-11AA-AA-11-00306543ECAC";

typedef struct {
    ACMContextCreateWithFlagsFn context_create;
    ACMCredentialCreateFn credential_create;
    ACMCredentialSetPropertyFn credential_set_property;
    ACMContextAddCredentialWithScopeFn context_add_credential;
    ACMContextGetExternalFormFn context_get_external_form;
    ACMContextDeleteFn context_delete;
    ACMCredentialDeleteFn credential_delete;
} ACMFunctions;

static int load_acm_functions(ACMFunctions *functions)
{
    memset(functions, 0, sizeof(*functions));
    const char *paths[] = {
        "/System/Library/PrivateFrameworks/LocalAuthenticationCredentialServices.framework/LocalAuthenticationCredentialServices",
        "/System/Library/PrivateFrameworks/LocalAuthenticationCredentialServices.framework/Versions/A/LocalAuthenticationCredentialServices",
    };
    void *library = NULL;
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]) && !library; i++)
        library = dlopen(paths[i], RTLD_LAZY);
    if (!library)
        return -1;
    functions->context_create =
        (ACMContextCreateWithFlagsFn)dlsym(library, "ACMContextCreateWithFlags");
    functions->credential_create =
        (ACMCredentialCreateFn)dlsym(library, "ACMCredentialCreate");
    functions->credential_set_property =
        (ACMCredentialSetPropertyFn)dlsym(library, "ACMCredentialSetProperty");
    functions->context_add_credential =
        (ACMContextAddCredentialWithScopeFn)dlsym(
            library, "ACMContextAddCredentialWithScope");
    functions->context_get_external_form =
        (ACMContextGetExternalFormFn)dlsym(library, "ACMContextGetExternalForm");
    functions->context_delete = (ACMContextDeleteFn)dlsym(library, "ACMContextDelete");
    functions->credential_delete = (ACMCredentialDeleteFn)dlsym(library, "ACMCredentialDelete");
    int missing = !functions->context_create || !functions->credential_create ||
                  !functions->credential_set_property || !functions->context_add_credential ||
                  !functions->context_get_external_form || !functions->context_delete ||
                  !functions->credential_delete;
    if (missing) {
        dlclose(library);
        return -1;
    }
    return 0;
}

/* Same passphrase-to-passdata context fdesetup uses for FileVault credentials:
 * ACM credential type 13 (passphrase), property 701 (passphrase), scope 1. */
static CFDataRef create_secure_password_context(
    const ACMFunctions *acm, const unsigned char *passphrase, long length, int *error)
{
    *error = 0;
    if (length <= 0 || length >= 128) {
        *error = 1001;
        return NULL;
    }
    void *context = NULL;
    int status = acm->context_create(&context, 0);
    if (status != 0 || !context) {
        *error = status ? status : 1002;
        if (context)
            acm->context_delete(context, 1);
        return NULL;
    }
    void *credential = NULL;
    status = acm->credential_create(0xd, &credential);
    if (status == 0 && credential) {
        status = acm->credential_set_property(
            credential, 0x2bd, passphrase, (size_t)length);
        if (status == 0)
            status = acm->context_add_credential(context, credential, 1);
        acm->credential_delete(credential);
    }
    if (status != 0) {
        *error = status;
        acm->context_delete(context, 1);
        return NULL;
    }
    CFDataRef passdata = NULL;
    CFDataRef *slot = &passdata;
    __block int callback_error = 0;
    status = acm->context_get_external_form(
        context, ^(const void *bytes, uint32_t bytes_length) {
          if (!bytes || bytes_length == 0) {
              callback_error = 1003;
              return;
          }
          if (*slot)
              CFRelease(*slot);
          *slot = CFDataCreate(kCFAllocatorDefault, bytes, (CFIndex)bytes_length);
          if (!*slot)
              callback_error = 1004;
        });
    acm->context_delete(context, 1);
    if (status != 0 || callback_error != 0 || !passdata) {
        *error = status ? status : (callback_error ? callback_error : 1005);
        if (passdata)
            CFRelease(passdata);
        return NULL;
    }
    return passdata;
}

int aurora_apfs_generate_personal_recovery_key(
    const char *device, const unsigned char *password, long password_length, char *output,
    long capacity)
{
    if (!device || !*device || !password || password_length <= 0 || !output || capacity < 30)
        return 1000;
    output[0] = 0;
    int result = 1000;
    void *apfs = dlopen("/System/Library/PrivateFrameworks/APFS.framework/APFS", RTLD_LAZY);
    if (!apfs)
        return 1006;
    CFStringRef (*generate)(void) =
        (CFStringRef (*)(void))dlsym(apfs, "APFSVolumeGeneratePersonalRecoveryKey");
    APFSVolumeAddUnlockRecordsWithOptionsFn add_records =
        (APFSVolumeAddUnlockRecordsWithOptionsFn)dlsym(
            apfs, "APFSVolumeAddUnlockRecordsWithOptions");
    if (!generate || !add_records) {
        result = 1007;
        goto done_apfs;
    }
    ACMFunctions acm;
    if (load_acm_functions(&acm) != 0) {
        result = 1008;
        goto done_apfs;
    }
    CFStringRef generated = generate();
    if (!generated) {
        result = 1009;
        goto done_apfs;
    }
    char key[128] = {0};
    if (!CFStringGetCString(generated, key, sizeof(key), kCFStringEncodingUTF8) || !key[0]) {
        result = 1010;
        CFRelease(generated);
        goto done_apfs;
    }
    CFRelease(generated);
    int error = 0;
    CFDataRef auth_passdata = create_secure_password_context(&acm, password, password_length, &error);
    if (!auth_passdata) {
        result = error ? error : 1011;
        goto done_key;
    }
    CFDataRef new_passdata =
        create_secure_password_context(&acm, (const unsigned char *)key, (long)strlen(key), &error);
    if (!new_passdata) {
        result = error ? error : 1012;
        CFRelease(auth_passdata);
        goto done_key;
    }
    CFMutableDictionaryRef records = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef recovery_uuid_string = CFStringCreateWithCString(
        kCFAllocatorDefault, kPersonalRecoveryUUID, kCFStringEncodingUTF8);
    if (!records || !recovery_uuid_string) {
        result = 1013;
    } else {
        CFDictionaryAddValue(records, recovery_uuid_string, new_passdata);
        uuid_t recovery_uuid;
        int parsed = uuid_parse(kPersonalRecoveryUUID, recovery_uuid);
        if (parsed != 0) {
            result = 1014;
        } else {
            int added = add_records(device, recovery_uuid, auth_passdata, records, 2);
            if (added == 0) {
                size_t length = strlen(key);
                if (length + 1 <= (size_t)capacity) {
                    memcpy(output, key, length + 1);
                    result = 0;
                } else {
                    result = 1015;
                }
            } else {
                result = added;
            }
        }
    }
    if (records)
        CFRelease(records);
    if (recovery_uuid_string)
        CFRelease(recovery_uuid_string);
    CFRelease(new_passdata);
    CFRelease(auth_passdata);
done_key:
    memset(key, 0, sizeof(key));
done_apfs:
    dlclose(apfs);
    if (result != 0)
        output[0] = 0;
    return result;
}
