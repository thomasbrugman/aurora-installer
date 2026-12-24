#include "account-command.h"
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <string.h>
#include <uuid/uuid.h>

int aurora_apfs_volume_group_uuid(const char *device, char *output, long capacity)
{
    if (!device || !output || capacity < 37)
        return -1;
    void *library = dlopen("/System/Library/PrivateFrameworks/APFS.framework/APFS", RTLD_LAZY);
    if (!library)
        return -1;
    int (*get_group)(const char *, uuid_t) = dlsym(library, "APFSGetVolumeGroupID");
    int result = -1;
    if (get_group) {
        uuid_t uuid = {0};
        result = get_group(device, uuid);
        if (!result)
            uuid_unparse_upper(uuid, output);
    }
    dlclose(library);
    return result;
}

/* Generate a FileVault Personal Recovery Key string with Apple's APFS
 * framework wrapper. The volume device is accepted so this function can also
 * enroll the key once the unlock record derivation is implemented. */
int aurora_apfs_generate_personal_recovery_key(const char *device, char *output, long capacity)
{
    if (!device || !*device || !output || capacity < 2)
        return -1;
    output[0] = 0;
    void *library = dlopen("/System/Library/PrivateFrameworks/APFS.framework/APFS", RTLD_LAZY);
    if (!library)
        return -2;
    CFStringRef (*generate)(void) =
        (CFStringRef (*)(void))dlsym(library, "APFSVolumeGeneratePersonalRecoveryKey");
    int result = -3;
    if (generate) {
        CFStringRef key = generate();
        if (!key) {
            result = -4;
        } else if (!CFStringGetCString(
                       key, output, (CFIndex)capacity, kCFStringEncodingUTF8) ||
                   !output[0]) {
            result = -5;
        } else {
            result = 0;
        }
        if (key)
            CFRelease(key);
    }
    if (result != 0)
        output[0] = 0;
    dlclose(library);
    return result;
}
