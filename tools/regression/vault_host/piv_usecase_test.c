/* PIV APDU/Use Case/Record contract; crypto and native Vault I/O are test doubles. */
#include "protocol/piv_apdu.h"
#include "auth/card_pin_sessions.h"
#include "hal/crypto.h"
#include "hal/vault_storage.h"
#include "hal/vault_storage_private.h"
#include "hal/random.h"
#include "record/record_utils.h"
#include "usecase/piv.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

bool bluekey_runtime_read_only(void) { return false; }
bool bluekey_device_backup_active(int64_t now) { (void)now; return false; }

static struct { char name[22]; uint8_t data[1600]; size_t size; } rows[16];
static const char *fail_write, *fail_remove;
static int locate(const char *path) {
    for (int i = 0; i < 16; ++i) if (!strcmp(path, rows[i].name)) return i;
    return -1;
}
bluekey_result vault_item_exists(const char *path)
{ return locate(path) < 0 ? BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND : BLUEKEY_OK; }
bluekey_result vault_read_item(const char *p, const vault_item_key *k, uint8_t *out, size_t c, size_t *n)
{
    assert(k->bytes[0] == 42);
    int i = locate(p);
    if (i < 0) return BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND;
    *n = rows[i].size;
    if (c < *n) return BLUEKEY_ERR_BUFFER_TOO_SMALL;
    memcpy(out, rows[i].data, *n);
    return BLUEKEY_OK;
}
bluekey_result vault_read_item_limited(const char *path, const vault_item_key *key,
    uint8_t *out, size_t capacity, size_t limit, size_t *length)
{
    const bluekey_result rc = vault_read_item(path, key, out, capacity, length);
    if ((rc == BLUEKEY_OK || rc == BLUEKEY_ERR_BUFFER_TOO_SMALL) && *length > limit) {
        *length = 0;
        return BLUEKEY_ERR_RECORD_FORMAT_INVALID;
    }
    return rc;
}

bluekey_result vault_write_item(const char *p, const vault_item_key *k, const uint8_t *in, size_t n)
{
    assert(k->bytes[0] == 42 && n <= sizeof(rows[0].data));
    int i = locate(p);
    if (i < 0) for (int j = 0; j < 16; ++j) if (!rows[j].name[0]) { i = j; break; }
    assert(i >= 0);
    strcpy(rows[i].name, p);
    memcpy(rows[i].data, in, n); rows[i].size = n;
    if (fail_write && !strcmp(p, fail_write)) return BLUEKEY_ERR_IO_FAILURE;
    return BLUEKEY_OK;
}
bluekey_result vault_delete_item(const char *path)
{
    if (fail_remove && !strcmp(path, fail_remove)) return BLUEKEY_ERR_IO_FAILURE;
    int i = locate(path);
    if (i < 0) return BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND;
    memset(rows + i, 0, sizeof(rows[i])); return BLUEKEY_OK;
}
bluekey_result vault_delete_namespace(const char *path) { assert(!strcmp(path,"piv")); return BLUEKEY_OK; }
bluekey_result record_prepare_root_key(bk_scope scope, const char *name, vault_item_key *key)
{ assert(scope == BK_SCOPE_PIV && !name); key->bytes[0] = 42; return BLUEKEY_OK; }
bluekey_result record_read_exact(const char *p, const vault_item_key *k, uint8_t *wire, size_t n, bluekey_result missing)
{
    size_t got = 0;
    bluekey_result rc = vault_read_item(p, k, wire, n, &got);
    return rc == BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND ? missing : rc == BLUEKEY_OK && got != n ? BLUEKEY_ERR_RECORD_FORMAT_INVALID : rc;
}
bluekey_result record_next_filename(const char *path, vault_namespace_cursor *cursor, vault_item_filename *out)
{
    assert(!strcmp(path,"piv")); (void)cursor;
    for (int i = 0; i < 16; ++i)
        if (!strncmp(rows[i].name,"piv/",4)) { strcpy(out->text, rows[i].name+4); return BLUEKEY_OK; }
    return BLUEKEY_CURSOR_END;
}
bluekey_result random_bytes(void *out, size_t n) { memset(out, 0x55, n); return BLUEKEY_OK; }
int64_t platform_time_us(void) { return 1; }
uint32_t usb_device_serial(void) { return 0x01020304; }
bool usb_ccid_card_active(void) { return true; }
bool usb_card_confirm_touch(int64_t timeout, bool (*valid)(uint32_t), uint32_t epoch)
{ return timeout == INT64_C(15000000) && valid(epoch); }
bluekey_result bluekey_aes_block(const uint8_t *k, size_t l, const uint8_t in[16], uint8_t out[16])
{ assert(k && l); memcpy(out, in, 16); return BLUEKEY_OK; }
bluekey_result bluekey_p256_generate(uint8_t scalar[32], uint8_t key[65])
{ memset(scalar,1,32); memset(key,4,65); return BLUEKEY_OK; }
bluekey_result bluekey_p256_key_import(bluekey_p256_key *k, bluekey_p256_usage use, const uint8_t *input, size_t n)
{ assert(input && n == 32); k->opaque = (uint64_t)use+1; return BLUEKEY_OK; }
bluekey_result bluekey_p256_key_public(const bluekey_p256_key *key, uint8_t out[65])
{ assert(key->opaque); memset(out,4,65); return BLUEKEY_OK; }
void bluekey_p256_key_clear(bluekey_p256_key *k) { k->opaque = 0; }
bluekey_result bluekey_p256_key_sign_hash(const bluekey_p256_key *key, const uint8_t d[32], uint8_t out[64])
{ assert(key->opaque && d); memset(out,1,64); return BLUEKEY_OK; }
bluekey_result bluekey_p256_key_agree(const bluekey_p256_key *key, const uint8_t p[65], uint8_t out[32])
{ assert(key->opaque && p[0] == 4); memset(out,2,32); return BLUEKEY_OK; }
int mbedtls_ct_memcmp(const void *a, const void *b, size_t n) { return memcmp(a,b,n); }
void mbedtls_platform_zeroize(void *data, size_t n) { memset(data,0,n); }
static uint8_t buffer[256];
static unsigned command(uint8_t ins,uint8_t p1,uint8_t p2,const uint8_t *data,size_t length)
{
    const smartcard_apdu req = {.command=ins,.p1=p1,.p2=p2,.data=data,.length=length};
    size_t n = usb_ccid_piv_apdu(&req, buffer, sizeof(buffer));
    assert(n >= 2); return (unsigned)buffer[n-2] << 8 | buffer[n-1];
}
int main(void)
{
    const uint8_t pin[8] = {'1','2','3','4','5','6',0xff,0xff}, bad[16] = {0};
    const uint8_t printed[] = {0x5c,3,0x5f,0xc1,9};
    assert(command(0xcb,0x3f,0xff,printed,sizeof(printed))==0x6982);
    assert(command(0x20,0,0x80,NULL,0)==0x63c3);
    assert(command(0x20,0,0x80,bad,8)==0x63c2);
    usb_ccid_piv_reset();
    assert(command(0x20,0,0x80,NULL,0)==0x63c2);
    assert(command(0x20,0,0x80,pin,8)==0x9000);

    assert(command(0xcb,0x3f,0xff,printed,sizeof(printed))==0x6a82);
    const uint8_t gen[]={0xac,3,0x80,1,0x11};
    const uint8_t begin[]={0x7c,2,0x80,0};
    uint8_t finish[38]={0x7c,36,0x80,16,[20]=0x81,[21]=16};
    assert(command(0x47,0,0x9c,gen,sizeof(gen))==0x6982);
    assert(command(0x87,0x0a,0x9b,begin,sizeof(begin))==0x9000);
    memcpy(finish+4, buffer+4,16);
    assert(command(0x87,0x0a,0x9b,NULL,0)==0x6982);
    assert(command(0x87,0x0a,0x9b,finish,sizeof(finish))==0x6982);
    assert(command(0x87,0x0a,0x9b,begin,sizeof(begin))==0x9000);
    memcpy(finish+4, buffer+4,16);
    assert(command(0x87,0x0a,0x9b,finish,sizeof(finish))==0x9000);
    assert(command(0x47,0,0x9c,gen,sizeof(gen))==0x9000);
    assert(command(0xf7,0,0x9c,NULL,0)==0x9000);
    uint8_t sign[38]={0x7c,36,0x82,0,0x81,32};
    assert(command(0x87,0x11,0x9c,sign,sizeof(sign))==0x6982);
    assert(command(0x20,0,0x80,pin,8)==0x9000);
    assert(command(0x87,0x11,0x9c,sign,sizeof(sign))==0x9000);
    assert(command(0x87,0x11,0x9c,sign,sizeof(sign))==0x6982);

    assert(command(0x47,0,0x9d,gen,sizeof(gen))==0x9000);
    uint8_t reordered[38] = {0x7c,36,0x81,32,[36]=0x82};
    assert(command(0x87,0x11,0x9d,reordered,sizeof(reordered))==0x9000);
    assert(command(0x24,0,0x80,bad,16)==0x63c2);
    assert(command(0xcb,0x3f,0xff,printed,sizeof(printed))==0x6982);
    assert(command(0x20,0,0x80,pin,8)==0x9000);
    const uint8_t cert[]={0x5c,3,0x5f,0xc1,0x0b,0x53,1,0xaa};
    assert(command(0xdb,0x3f,0xff,cert,sizeof(cert))==0x9000);
    fail_write = "piv/cert82";
    assert(command(0xf6,0x82,0x9d,NULL,0)!=0x9000);
    fail_write = NULL;
    assert(locate("piv/key9d") >= 0 && locate("piv/key82") < 0 && locate("piv/cert82") < 0);
    fail_remove = "piv/key9d";
    assert(command(0xf6,0x82,0x9d,NULL,0)!=0x9000);
    assert(locate("piv/move") >= 0 && bluekey_piv_resume_move(false) != BLUEKEY_OK);
    fail_remove = NULL;
    assert(bluekey_piv_resume_move(true) == BLUEKEY_OK && locate("piv/move") < 0);
    assert(locate("piv/key9d") < 0 && locate("piv/key82") >= 0);
    assert(command(0xcb,0x3f,0xff,cert,5)==0x6a82);
    const uint8_t retired[]={0x5c,3,0x5f,0xc1,0x0d};
    assert(command(0xcb,0x3f,0xff,retired,sizeof(retired))==0x9000);
    assert(command(0xf6,0xff,0x82,NULL,0)==0x9000);

    assert(command(0xfb,0,0,NULL,0)==0x6982);
    for (unsigned i = 0; i < 3; ++i) {
       assert(command(0x20,0,0x80,bad,8)==0x63c2-i);
       assert(command(0x24,0,0x81,bad,16)==0x63c2-i);
    }
    assert(command(0xfb,0,0,NULL,0)==0x9000);
    assert(command(0xf7,0,0x9c,NULL,0)==0x6a88);
    assert(command(0x20,0,0x80,pin,8)==0x9000);
    puts("PASS PIV APDU, typed Record, independent durable retries, one-use management witness, PIN policy, move/delete and reset");
}
