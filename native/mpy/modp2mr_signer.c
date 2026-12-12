/*
 * The MicroPython module `p2mr_signer`: a thin wrapper around p2mr_signer.h. Its
 * functions match p2mr/_native_ctypes.py, which does the same job on CPython.
 */
#include "py/objstr.h"
#include "py/runtime.h"

#include "p2mr_signer.h"

static const uint8_t *get_exact(mp_obj_t obj, size_t size) {
    mp_buffer_info_t buf;
    mp_get_buffer_raise(obj, &buf, MP_BUFFER_READ);
    if (buf.len != size) {
        mp_raise_msg_varg(&mp_type_ValueError, MP_ERROR_TEXT("expected %d bytes, got %d"), (int)size, (int)buf.len);
    }
    return buf.buf;
}

static void check_result(int code) {
    if (code != 0) {
        mp_raise_msg_varg(&mp_type_ValueError, MP_ERROR_TEXT("p2mr_signer error %d"), code);
    }
}

/*
 * shrincs_keygen(seed, depth) returns the secret key, the public key, and the top
 * leaves.
 */
static mp_obj_t mod_shrincs_keygen(mp_obj_t seed_in, mp_obj_t depth_in) {
    const uint8_t *seed = get_exact(seed_in, P2MR_SHRINCS_SEED_SIZE);
    mp_int_t depth = mp_obj_get_int(depth_in);
    if (depth < 0 || depth > 255) {
        mp_raise_ValueError(MP_ERROR_TEXT("depth"));
    }
    vstr_t seckey, pubkey, top_leaves;
    vstr_init_len(&seckey, P2MR_SHRINCS_SECKEY_SIZE);
    vstr_init_len(&pubkey, P2MR_SHRINCS_PUBKEY_SIZE);
    vstr_init_len(&top_leaves, P2MR_SHRINCS_TOP_LEAVES_SIZE);
    check_result(p2mr_shrincs_keygen(seed, (uint8_t)depth, (uint8_t *)seckey.buf, (uint8_t *)pubkey.buf,
                                     (uint8_t *)top_leaves.buf));
    mp_obj_t items[] = {mp_obj_new_bytes_from_vstr(&seckey), mp_obj_new_bytes_from_vstr(&pubkey),
                        mp_obj_new_bytes_from_vstr(&top_leaves)};
    return mp_obj_new_tuple(3, items);
}
static MP_DEFINE_CONST_FUN_OBJ_2(mod_shrincs_keygen_obj, mod_shrincs_keygen);

typedef struct {
    mp_obj_t callback;
    mp_obj_t exception;
} progress_t;

/*
 * An exception must not jump out through the signer, which would leave its buffers (and
 * secrets) allocated. Hold on to it, and raise it once the signer has returned.
 */
static void on_progress(uint16_t permille, void *userdata) {
    progress_t *progress = userdata;
    if (progress->exception != MP_OBJ_NULL) {
        return;
    }
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        mp_call_function_1(progress->callback, MP_OBJ_NEW_SMALL_INT(permille));
        nlr_pop();
    } else {
        progress->exception = MP_OBJ_FROM_PTR(nlr.ret_val);
    }
}

/*
 * shrincs_sign(seckey, msg, opt_rand=None, progress=None, top_leaves=None, ctx=b""), with
 * positional arguments only.
 */
static mp_obj_t mod_shrincs_sign(size_t n_args, const mp_obj_t *args) {
    const uint8_t *seckey = get_exact(args[0], P2MR_SHRINCS_SECKEY_SIZE);
    mp_buffer_info_t msg;
    mp_get_buffer_raise(args[1], &msg, MP_BUFFER_READ);
    const uint8_t *opt_rand = NULL;
    if (n_args > 2 && args[2] != mp_const_none) {
        opt_rand = get_exact(args[2], 16);
    }
    progress_t progress = {n_args > 3 ? args[3] : mp_const_none, MP_OBJ_NULL};
    p2mr_progress_cb callback = progress.callback == mp_const_none ? NULL : on_progress;
    const uint8_t *top_leaves = NULL;
    if (n_args > 4 && args[4] != mp_const_none) {
        top_leaves = get_exact(args[4], P2MR_SHRINCS_TOP_LEAVES_SIZE);
    }
    mp_buffer_info_t ctx = {0};
    if (n_args > 5) {
        mp_get_buffer_raise(args[5], &ctx, MP_BUFFER_READ);
    }

    vstr_t sig;
    vstr_init_len(&sig, P2MR_SHRINCS_SIG_SIZE);
    int code = p2mr_shrincs_sign(seckey, msg.buf, msg.len, ctx.buf, ctx.len, opt_rand, top_leaves,
                                 callback, &progress, (uint8_t *)sig.buf);
    if (progress.exception != MP_OBJ_NULL) {
        nlr_raise(progress.exception);
    }
    check_result(code);
    return mp_obj_new_bytes_from_vstr(&sig);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_shrincs_sign_obj, 2, 6, mod_shrincs_sign);

/* shrincs_verify(pubkey, msg, sig, ctx=b"") */
static mp_obj_t mod_shrincs_verify(size_t n_args, const mp_obj_t *args) {
    const uint8_t *pubkey = get_exact(args[0], P2MR_SHRINCS_PUBKEY_SIZE);
    mp_buffer_info_t msg, sig, ctx = {0};
    mp_get_buffer_raise(args[1], &msg, MP_BUFFER_READ);
    mp_get_buffer_raise(args[2], &sig, MP_BUFFER_READ);
    if (n_args > 3) {
        mp_get_buffer_raise(args[3], &ctx, MP_BUFFER_READ);
    }
    return mp_obj_new_bool(p2mr_shrincs_verify(pubkey, msg.buf, msg.len, ctx.buf, ctx.len, sig.buf, sig.len) == 0);
}
static MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_shrincs_verify_obj, 3, 4, mod_shrincs_verify);

static mp_obj_t mod_p521_seckey(mp_obj_t material_in) {
    vstr_t seckey;
    const uint8_t *material = get_exact(material_in, 128);
    vstr_init_len(&seckey, P2MR_P521_SECKEY_SIZE);
    check_result(p2mr_p521_seckey(material, (uint8_t *)seckey.buf));
    return mp_obj_new_bytes_from_vstr(&seckey);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_p521_seckey_obj, mod_p521_seckey);

static mp_obj_t mod_p521_pubkey(mp_obj_t seckey_in) {
    vstr_t pubkey;
    const uint8_t *seckey = get_exact(seckey_in, P2MR_P521_SECKEY_SIZE);
    vstr_init_len(&pubkey, P2MR_P521_PUBKEY_SIZE);
    check_result(p2mr_p521_pubkey(seckey, (uint8_t *)pubkey.buf));
    return mp_obj_new_bytes_from_vstr(&pubkey);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_p521_pubkey_obj, mod_p521_pubkey);

static mp_obj_t mod_p521_sign(mp_obj_t seckey_in, mp_obj_t msg_in, mp_obj_t aux_in) {
    const uint8_t *seckey = get_exact(seckey_in, P2MR_P521_SECKEY_SIZE);
    const uint8_t *aux = get_exact(aux_in, 32);
    mp_buffer_info_t msg;
    mp_get_buffer_raise(msg_in, &msg, MP_BUFFER_READ);
    vstr_t sig;
    vstr_init_len(&sig, P2MR_P521_SIG_SIZE);
    check_result(p2mr_p521_sign(seckey, msg.buf, msg.len, aux, (uint8_t *)sig.buf));
    return mp_obj_new_bytes_from_vstr(&sig);
}
static MP_DEFINE_CONST_FUN_OBJ_3(mod_p521_sign_obj, mod_p521_sign);

static mp_obj_t mod_p521_keypair(mp_obj_t seckey_in) {
    vstr_t keypair;
    const uint8_t *seckey = get_exact(seckey_in, P2MR_P521_SECKEY_SIZE);
    vstr_init_len(&keypair, P2MR_P521_KEYPAIR_SIZE);
    check_result(p2mr_p521_keypair(seckey, (uint8_t *)keypair.buf));
    return mp_obj_new_bytes_from_vstr(&keypair);
}
static MP_DEFINE_CONST_FUN_OBJ_1(mod_p521_keypair_obj, mod_p521_keypair);

static mp_obj_t mod_p521_sign_keypair(mp_obj_t keypair_in, mp_obj_t msg_in, mp_obj_t aux_in) {
    const uint8_t *keypair = get_exact(keypair_in, P2MR_P521_KEYPAIR_SIZE);
    const uint8_t *aux = get_exact(aux_in, 32);
    mp_buffer_info_t msg;
    mp_get_buffer_raise(msg_in, &msg, MP_BUFFER_READ);
    vstr_t sig;
    vstr_init_len(&sig, P2MR_P521_SIG_SIZE);
    check_result(p2mr_p521_sign_keypair(keypair, msg.buf, msg.len, aux, (uint8_t *)sig.buf));
    return mp_obj_new_bytes_from_vstr(&sig);
}
static MP_DEFINE_CONST_FUN_OBJ_3(mod_p521_sign_keypair_obj, mod_p521_sign_keypair);

static mp_obj_t mod_p521_verify(mp_obj_t pubkey_in, mp_obj_t msg_in, mp_obj_t sig_in) {
    mp_buffer_info_t pubkey, msg, sig;
    mp_get_buffer_raise(pubkey_in, &pubkey, MP_BUFFER_READ);
    mp_get_buffer_raise(msg_in, &msg, MP_BUFFER_READ);
    mp_get_buffer_raise(sig_in, &sig, MP_BUFFER_READ);
    return mp_obj_new_bool(
        pubkey.len == P2MR_P521_PUBKEY_SIZE && sig.len == P2MR_P521_SIG_SIZE &&
        p2mr_p521_verify(pubkey.buf, msg.buf, msg.len, sig.buf) == 0);
}
static MP_DEFINE_CONST_FUN_OBJ_3(mod_p521_verify_obj, mod_p521_verify);

static const mp_rom_map_elem_t p2mr_signer_globals_table[] = {
    {MP_ROM_QSTR(MP_QSTR___name__), MP_ROM_QSTR(MP_QSTR_p2mr_signer)},
    {MP_ROM_QSTR(MP_QSTR_shrincs_keygen), MP_ROM_PTR(&mod_shrincs_keygen_obj)},
    {MP_ROM_QSTR(MP_QSTR_shrincs_sign), MP_ROM_PTR(&mod_shrincs_sign_obj)},
    {MP_ROM_QSTR(MP_QSTR_shrincs_verify), MP_ROM_PTR(&mod_shrincs_verify_obj)},
    {MP_ROM_QSTR(MP_QSTR_p521_seckey), MP_ROM_PTR(&mod_p521_seckey_obj)},
    {MP_ROM_QSTR(MP_QSTR_p521_pubkey), MP_ROM_PTR(&mod_p521_pubkey_obj)},
    {MP_ROM_QSTR(MP_QSTR_p521_sign), MP_ROM_PTR(&mod_p521_sign_obj)},
    {MP_ROM_QSTR(MP_QSTR_p521_keypair), MP_ROM_PTR(&mod_p521_keypair_obj)},
    {MP_ROM_QSTR(MP_QSTR_p521_sign_keypair), MP_ROM_PTR(&mod_p521_sign_keypair_obj)},
    {MP_ROM_QSTR(MP_QSTR_p521_verify), MP_ROM_PTR(&mod_p521_verify_obj)},
};
static MP_DEFINE_CONST_DICT(p2mr_signer_globals, p2mr_signer_globals_table);

const mp_obj_module_t p2mr_signer_user_cmodule = {
    .base = {&mp_type_module},
    .globals = (mp_obj_dict_t *)&p2mr_signer_globals,
};

MP_REGISTER_MODULE(MP_QSTR_p2mr_signer, p2mr_signer_user_cmodule);
