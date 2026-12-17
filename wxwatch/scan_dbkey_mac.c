/* 从 macOS 微信进程内存中主动扫描 SQLCipher 4 数据库密钥。
 *
 * 需要 root（或管理员授权）且关闭 SIP。
 * 支持五重策略，互为补充：
 *   1. 固定 32 字节异或掩码盖住的 x'<64hex>[32hex]' 记录（微信 4.x 新格式，含 5 字节 O(1) 预筛）
 *   2. 明文 x'<64hex>[32hex]' 记录（微信 4.0 / 旧版 WCDB）
 *   3. 按目标数据库的 16 字节 salt 搜索内存邻域中的 32 字节原始密钥（含 1 跳指针）
 *   4. Pass 2 指针追踪：针对未解库，按 Pass 1 记下的 salt 虚拟地址反查引用它的
 *      SQLCipher codec_ctx，再追踪 1~2 跳指针（cipher_ctx -> key）并用 page-1
 *      HMAC-SHA512 直接校验。
 *   5. Pass 3 只读数据区兜底：若仍有未解库，补扫可读非执行（RO 非代码）段。
 *
 * 容错与防漏扫：
 *   - 使用 2MB 分块；单块读取遇坏页/守卫页失败时自动降级为 64KB 子块继续读，不丢弃整段堆内存。
 *   - 推进到下一段区域后重置 submap depth，防止越过 submap 边界漏扫。
 *   - 单段上限放宽至 2GB。
 *
 * 用法：
 *   scan_dbkey_mac <pid> [db_path ...]
 *   scan_dbkey_mac --file <dump_path> [db_path ...]   (仅供离线自测)
 * 输出：
 *   stdout: WXMEM <64位小写十六进制密钥>
 *   stderr: 脱敏进度与错误信息（绝不打印密钥或内存原始内容）
 */

#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <ctype.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PAGE_SIZE_SC4 4096
#define SALT_SIZE 16
#define HMAC_SIZE 64
#define KEY_SIZE 32
#define MAX_RECORD 195
#define CHUNK_SIZE (2 * 1024 * 1024)
#define SUB_CHUNK_SIZE (64 * 1024)
#define CHUNK_OVERLAP 2048
#define MAX_REGION_SIZE (2ULL * 1024 * 1024 * 1024)
#define SALT_WINDOW 512
#define MAX_SEEN_KEYS 4096
#define MAX_SALT_HITS_PER_TARGET 32
#define MAX_VISITED_PTRS 8192
#define PROGRESS_STEP_BYTES (128ULL * 1024 * 1024)

static const uint8_t CIPHER_XOR_MASK[32] = {
    0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00,
    0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48, 0x8b,
    0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48,
    0x89, 0x44, 0x25, 0x40, 0x48, 0x58, 0x4c, 0x24,
};

static uint8_t HEX_LUT[256];
static int8_t HEX_VAL_LUT[256];
static uint8_t ROT_MASK[32][MAX_RECORD + 32];

static void init_tables(void) {
    memset(HEX_LUT, 0, sizeof(HEX_LUT));
    memset(HEX_VAL_LUT, -1, sizeof(HEX_VAL_LUT));
    for (int c = '0'; c <= '9'; c++) {
        HEX_LUT[c] = 1;
        HEX_VAL_LUT[c] = (int8_t)(c - '0');
    }
    for (int c = 'a'; c <= 'f'; c++) {
        HEX_LUT[c] = 1;
        HEX_VAL_LUT[c] = (int8_t)(10 + (c - 'a'));
    }
    for (int c = 'A'; c <= 'F'; c++) {
        HEX_LUT[c] = 1;
        HEX_VAL_LUT[c] = (int8_t)(10 + (c - 'A'));
    }
    for (size_t phase = 0; phase < 32; phase++) {
        for (size_t i = 0; i < MAX_RECORD + 32; i++) {
            ROT_MASK[phase][i] = CIPHER_XOR_MASK[(phase + i) & 31];
        }
    }
}

typedef struct {
    uint8_t page[PAGE_SIZE_SC4];
    uint8_t salt[SALT_SIZE];
    uint8_t mac_salt[SALT_SIZE];
    uint8_t payload[PAGE_SIZE_SC4 - SALT_SIZE - HMAC_SIZE + 4];
    uint8_t stored_mac[HMAC_SIZE];
    int solved;
    uint64_t salt_addrs[MAX_SALT_HITS_PER_TARGET];
    size_t salt_addr_count;
} DbTarget;

typedef struct {
    uint8_t keys[MAX_SEEN_KEYS][KEY_SIZE];
    size_t count;
} KeySet;

typedef struct {
    uint64_t addrs[MAX_VISITED_PTRS];
    size_t count;
} PtrSet;

static int parse_hex_bytes(const uint8_t *src, size_t byte_len, uint8_t *out) {
    for (size_t i = 0; i < byte_len; i++) {
        int hi = HEX_VAL_LUT[src[i * 2]];
        int lo = HEX_VAL_LUT[src[i * 2 + 1]];
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int key_is_trivial(const uint8_t key[KEY_SIZE]) {
    uint8_t first = key[0];
    int all_same = 1;
    int zero_count = 0;
    for (size_t i = 0; i < KEY_SIZE; i++) {
        if (key[i] != first) all_same = 0;
        if (key[i] == 0) zero_count++;
    }
    return all_same || zero_count > 24;
}

static int looks_like_user_ptr(uint64_t p) {
    return p >= 0x100000000ULL && p < 0x0000800000000000ULL && (p & 7ULL) == 0;
}

static uint64_t read_u64_le(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static int ptrset_add(PtrSet *set, uint64_t addr) {
    for (size_t i = 0; i < set->count; i++) {
        if (set->addrs[i] == addr) return 0;
    }
    if (set->count < MAX_VISITED_PTRS) {
        set->addrs[set->count++] = addr;
        return 1;
    }
    return 0;
}

static int verify_target(const DbTarget *t, const uint8_t key[KEY_SIZE]) {
    uint8_t mac_key[KEY_SIZE];
    uint8_t computed[HMAC_SIZE];
    if (CCKeyDerivationPBKDF(
            kCCPBKDF2,
            (const char *)key,
            KEY_SIZE,
            t->mac_salt,
            SALT_SIZE,
            kCCPRFHmacAlgSHA512,
            2,
            mac_key,
            KEY_SIZE) != kCCSuccess) {
        return 0;
    }
    CCHmac(kCCHmacAlgSHA512, mac_key, KEY_SIZE, t->payload, sizeof(t->payload), computed);
    return memcmp(computed, t->stored_mac, HMAC_SIZE) == 0;
}

static int keyset_add(KeySet *set, const uint8_t key[KEY_SIZE]) {
    for (size_t i = 0; i < set->count; i++) {
        if (memcmp(set->keys[i], key, KEY_SIZE) == 0) return 0;
    }
    if (set->count < MAX_SEEN_KEYS) {
        memcpy(set->keys[set->count++], key, KEY_SIZE);
    }
    return 1;
}

static void emit_key(KeySet *emitted, const uint8_t key[KEY_SIZE]) {
    if (!keyset_add(emitted, key)) return;
    fputs("WXMEM ", stdout);
    for (size_t i = 0; i < KEY_SIZE; i++) {
        fprintf(stdout, "%02x", key[i]);
    }
    fputc('\n', stdout);
    fflush(stdout);
}

static size_t count_solved_targets(const DbTarget *targets, size_t count) {
    size_t solved = 0;
    for (size_t i = 0; i < count; i++) {
        if (targets[i].solved) solved++;
    }
    return solved;
}

static int verify_and_mark_all(
    const uint8_t key[KEY_SIZE],
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted
) {
    if (key_is_trivial(key)) return 0;
    int matched = 0;
    for (size_t i = 0; i < target_count; i++) {
        if (!targets[i].solved && verify_target(&targets[i], key)) {
            targets[i].solved = 1;
            matched = 1;
        }
    }
    if (matched) {
        emit_key(emitted, key);
    }
    return matched;
}

static void check_and_emit_candidate(
    const uint8_t key[KEY_SIZE],
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted,
    int require_verify
) {
    if (key_is_trivial(key)) return;
    if (target_count == 0) {
        if (!require_verify) emit_key(emitted, key);
        return;
    }
    int matched = 0;
    for (size_t i = 0; i < target_count; i++) {
        if (targets[i].solved) continue;
        if (verify_target(&targets[i], key)) {
            targets[i].solved = 1;
            matched = 1;
        }
    }
    if (matched || !require_verify) {
        emit_key(emitted, key);
    }
}

static void accept_decoded_record(
    const uint8_t *decoded,
    size_t len,
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted
) {
    if (len < 67) return;
    if ((decoded[0] != 'x' && decoded[0] != 'X') || decoded[1] != '\'' || decoded[len - 1] != '\'') {
        return;
    }
    const uint8_t *run = decoded + 2;
    size_t run_len = len - 3;
    if (run_len < 64 || run_len > 192) return;
    for (size_t i = 0; i < run_len; i++) {
        if (!HEX_LUT[run[i]]) return;
    }

    size_t starts[16];
    size_t start_count = 0;
    starts[start_count++] = 0;
    if (run_len > 96) {
        for (size_t s = 32; s + 64 <= run_len && start_count < 15; s += 32) {
            starts[start_count++] = s;
        }
        size_t tail = run_len - 64;
        int exists = 0;
        for (size_t i = 0; i < start_count; i++) {
            if (starts[i] == tail) exists = 1;
        }
        if (!exists && start_count < 16) starts[start_count++] = tail;
    }

    for (size_t i = 0; i < start_count; i++) {
        uint8_t key[KEY_SIZE];
        if (!parse_hex_bytes(run + starts[i], KEY_SIZE, key)) continue;
        int handled = 0;
        if (run_len >= starts[i] + 96) {
            uint8_t salt[SALT_SIZE];
            if (parse_hex_bytes(run + starts[i] + 64, SALT_SIZE, salt)) {
                for (size_t t = 0; t < target_count; t++) {
                    if (memcmp(targets[t].salt, salt, SALT_SIZE) == 0) {
                        handled = 1;
                        if (!targets[t].solved && verify_target(&targets[t], key)) {
                            targets[t].solved = 1;
                            emit_key(emitted, key);
                        }
                    }
                }
            }
        }
        if (!handled) {
            check_and_emit_candidate(key, targets, target_count, emitted, target_count > 0);
        }
    }
}

static void scan_plaintext_records(
    const uint8_t *buf,
    size_t n,
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted
) {
    if (n < 67) return;
    size_t limit = n - 66;
    for (size_t i = 0; i < limit; i++) {
        if ((buf[i] != 'x' && buf[i] != 'X') || buf[i + 1] != '\'') continue;
        if (!HEX_LUT[buf[i + 2]] || !HEX_LUT[buf[i + 3]] || !HEX_LUT[buf[i + 65]]) continue;
        size_t max_len = n - i;
        if (max_len > MAX_RECORD) max_len = MAX_RECORD;
        size_t length = 2;
        while (length < max_len) {
            uint8_t v = buf[i + length];
            if (v == '\'') {
                if (length >= 66) {
                    accept_decoded_record(buf + i, length + 1, targets, target_count, emitted);
                }
                break;
            }
            if (!HEX_LUT[v]) break;
            length++;
        }
    }
}

static void scan_masked_records(
    const uint8_t *buf,
    size_t n,
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted
) {
    if (n < 67) return;
    uint8_t decoded[MAX_RECORD];
    size_t limit = n - 66;
    for (size_t phase = 0; phase < 32; phase++) {
        const uint8_t *rot = ROT_MASK[phase];
        uint8_t p0 = (uint8_t)('x' ^ rot[0]);
        uint8_t p1 = (uint8_t)('\'' ^ rot[1]);
        uint8_t r2 = rot[2];
        uint8_t r3 = rot[3];
        uint8_t r4 = rot[4];
        uint8_t r5 = rot[5];
        uint8_t r65 = rot[65];
        for (size_t i = 0; i < limit; i++) {
            if (buf[i] != p0 || buf[i + 1] != p1) continue;
            /* O(1) 5 字节 hex 预筛，过滤 99.99%+ 误命中 */
            if (!HEX_LUT[buf[i + 2] ^ r2]
                || !HEX_LUT[buf[i + 3] ^ r3]
                || !HEX_LUT[buf[i + 4] ^ r4]
                || !HEX_LUT[buf[i + 5] ^ r5]
                || !HEX_LUT[buf[i + 65] ^ r65]) {
                continue;
            }
            size_t max_len = n - i;
            if (max_len > MAX_RECORD) max_len = MAX_RECORD;
            decoded[0] = 'x';
            decoded[1] = '\'';
            for (size_t len = 2; len < max_len; len++) {
                uint8_t v = (uint8_t)(buf[i + len] ^ rot[len]);
                decoded[len] = v;
                if (v == '\'') {
                    if (len >= 66) {
                        accept_decoded_record(decoded, len + 1, targets, target_count, emitted);
                    }
                    break;
                }
                if (!HEX_LUT[v]) break;
            }
        }
    }
}

static void record_salt_addr(DbTarget *t, uint64_t addr) {
    if (addr == 0) return;
    for (size_t i = 0; i < t->salt_addr_count; i++) {
        if (t->salt_addrs[i] == addr) return;
    }
    if (t->salt_addr_count < MAX_SALT_HITS_PER_TARGET) {
        t->salt_addrs[t->salt_addr_count++] = addr;
    }
}

static void test_ptr_for_target(
    mach_port_t task,
    uint64_t ptr,
    DbTarget *target,
    DbTarget *all_targets,
    size_t target_count,
    KeySet *emitted,
    PtrSet *visited,
    int depth
) {
    if (task == MACH_PORT_NULL || target->solved || !looks_like_user_ptr(ptr)) return;
    if (!ptrset_add(visited, ptr)) return;

    uint8_t block[256];
    mach_vm_size_t got = 0;
    size_t want = (depth > 0) ? sizeof(block) : KEY_SIZE;
    kern_return_t kr = mach_vm_read_overwrite(
        task,
        (mach_vm_address_t)ptr,
        (mach_vm_size_t)want,
        (mach_vm_address_t)block,
        &got
    );
    if (kr != KERN_SUCCESS || got < KEY_SIZE) return;

    if (!key_is_trivial(block) && verify_target(target, block)) {
        target->solved = 1;
        emit_key(emitted, block);
        verify_and_mark_all(block, all_targets, target_count, emitted);
        return;
    }

    if (depth <= 0 || got < 16) return;
    for (size_t off = 8; off + KEY_SIZE <= (size_t)got; off += 8) {
        if (!key_is_trivial(block + off) && verify_target(target, block + off)) {
            target->solved = 1;
            emit_key(emitted, block + off);
            verify_and_mark_all(block + off, all_targets, target_count, emitted);
            return;
        }
    }
    for (size_t off = 0; off + 8 <= (size_t)got && !target->solved; off += 8) {
        uint64_t next_ptr = read_u64_le(block + off);
        if (looks_like_user_ptr(next_ptr)) {
            test_ptr_for_target(task, next_ptr, target, all_targets, target_count, emitted, visited, depth - 1);
        }
    }
}

static void scan_salt_neighborhoods(
    mach_port_t task,
    uint64_t base_addr,
    const uint8_t *buf,
    size_t n,
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted,
    PtrSet *visited
) {
    if (target_count == 0 || n < SALT_SIZE) return;
    for (size_t t = 0; t < target_count; t++) {
        if (targets[t].solved) continue;
        uint8_t s0 = targets[t].salt[0];
        uint8_t s1 = targets[t].salt[1];
        for (size_t i = 0; i + SALT_SIZE <= n; i++) {
            if (buf[i] != s0 || buf[i + 1] != s1) continue;
            if (memcmp(buf + i, targets[t].salt, SALT_SIZE) != 0) continue;
            if (base_addr != 0) {
                record_salt_addr(&targets[t], base_addr + (uint64_t)i);
            }
            size_t win_start = (i > SALT_WINDOW) ? (i - SALT_WINDOW) : 0;
            size_t win_end = (i + SALT_SIZE + SALT_WINDOW <= n) ? (i + SALT_SIZE + SALT_WINDOW) : n;
            for (size_t off = (win_start + 7) & ~(size_t)7; off + KEY_SIZE <= win_end; off += 8) {
                if (key_is_trivial(buf + off)) continue;
                if (verify_target(&targets[t], buf + off)) {
                    targets[t].solved = 1;
                    emit_key(emitted, buf + off);
                    verify_and_mark_all(buf + off, targets, target_count, emitted);
                    break;
                }
            }
            if (!targets[t].solved && task != MACH_PORT_NULL) {
                for (size_t off = (win_start + 7) & ~(size_t)7; off + 8 <= win_end && !targets[t].solved; off += 8) {
                    uint64_t p = read_u64_le(buf + off);
                    if (looks_like_user_ptr(p)) {
                        test_ptr_for_target(task, p, &targets[t], targets, target_count, emitted, visited, 1);
                    }
                }
            }
            if (targets[t].solved) break;
        }
    }
}

static void scan_pointer_refs_in_chunk(
    mach_port_t task,
    const uint8_t *buf,
    size_t n,
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted,
    PtrSet *visited
) {
    if (n < 8) return;
    size_t limit = n & ~(size_t)7;
    for (size_t i = 0; i < limit; i += 8) {
        uint64_t val = read_u64_le(buf + i);
        if (!looks_like_user_ptr(val)) continue;
        for (size_t t = 0; t < target_count; t++) {
            if (targets[t].solved || targets[t].salt_addr_count == 0) continue;
            int hit = 0;
            for (size_t k = 0; k < targets[t].salt_addr_count; k++) {
                if (targets[t].salt_addrs[k] == val) {
                    hit = 1;
                    break;
                }
            }
            if (!hit) continue;
            size_t w0 = (i > 128) ? ((i - 128) & ~(size_t)7) : 0;
            size_t w1 = (i + 256 <= limit) ? (i + 256) : limit;
            for (size_t off = w0; off + 8 <= w1 && !targets[t].solved; off += 8) {
                uint64_t p = read_u64_le(buf + off);
                if (p == val || !looks_like_user_ptr(p)) continue;
                test_ptr_for_target(task, p, &targets[t], targets, target_count, emitted, visited, 1);
            }
        }
    }
}

static int all_targets_solved(const DbTarget *targets, size_t count) {
    if (count == 0) return 0;
    for (size_t i = 0; i < count; i++) {
        if (!targets[i].solved) return 0;
    }
    return 1;
}

static int has_unsolved_salt_addrs(const DbTarget *targets, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (!targets[i].solved && targets[i].salt_addr_count > 0) return 1;
    }
    return 0;
}

static size_t load_targets(int start_idx, int argc, char **argv, DbTarget **out_targets) {
    if (argc <= start_idx) {
        *out_targets = NULL;
        return 0;
    }
    size_t cap = (size_t)(argc - start_idx);
    DbTarget *list = calloc(cap, sizeof(DbTarget));
    if (!list) return 0;
    size_t count = 0;
    for (int i = start_idx; i < argc; i++) {
        FILE *fp = fopen(argv[i], "rb");
        if (!fp) continue;
        DbTarget *t = &list[count];
        size_t got = fread(t->page, 1, PAGE_SIZE_SC4, fp);
        fclose(fp);
        if (got < PAGE_SIZE_SC4) continue;
        if (memcmp(t->page, "SQLite format 3", 15) == 0) continue;
        memcpy(t->salt, t->page, SALT_SIZE);
        for (size_t b = 0; b < SALT_SIZE; b++) {
            t->mac_salt[b] = (uint8_t)(t->salt[b] ^ 0x3A);
        }
        size_t body_len = PAGE_SIZE_SC4 - SALT_SIZE - HMAC_SIZE;
        memcpy(t->payload, t->page + SALT_SIZE, body_len);
        t->payload[body_len + 0] = 1;
        t->payload[body_len + 1] = 0;
        t->payload[body_len + 2] = 0;
        t->payload[body_len + 3] = 0;
        memcpy(t->stored_mac, t->page + PAGE_SIZE_SC4 - HMAC_SIZE, HMAC_SIZE);
        t->solved = 0;
        t->salt_addr_count = 0;
        count++;
    }
    *out_targets = list;
    return count;
}

static void process_chunk(
    mach_port_t task,
    uint64_t chunk_addr,
    const uint8_t *buf,
    size_t got,
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted,
    PtrSet *visited,
    int pass
) {
    if (pass == 2) {
        scan_pointer_refs_in_chunk(task, buf, got, targets, target_count, emitted, visited);
        return;
    }
    scan_masked_records(buf, got, targets, target_count, emitted);
    if (!all_targets_solved(targets, target_count)) {
        scan_plaintext_records(buf, got, targets, target_count, emitted);
    }
    if (!all_targets_solved(targets, target_count)) {
        scan_salt_neighborhoods(task, chunk_addr, buf, got, targets, target_count, emitted, visited);
    }
}

static void walk_process_regions(
    mach_port_t task,
    uint8_t *buffer,
    DbTarget *targets,
    size_t target_count,
    KeySet *emitted,
    PtrSet *visited,
    int pass,
    int ro_fallback
) {
    mach_vm_address_t address = 0;
    natural_t depth = 0;
    uint64_t scanned_bytes = 0;
    uint64_t next_report = PROGRESS_STEP_BYTES;
    while (!all_targets_solved(targets, target_count)) {
        mach_vm_size_t size = 0;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region_recurse(
            task,
            &address,
            &size,
            &depth,
            (vm_region_recurse_info_t)&info,
            &info_count
        );
        if (kr != KERN_SUCCESS) break;

        if (info.is_submap) {
            depth++;
            continue;
        }

        int match_prot = 0;
        if (!ro_fallback) {
            match_prot = (info.protection & VM_PROT_READ) && (info.protection & VM_PROT_WRITE);
        } else {
            match_prot = (info.protection & VM_PROT_READ)
                && !(info.protection & VM_PROT_WRITE)
                && !(info.protection & VM_PROT_EXECUTE);
        }

        if (match_prot && size > 0 && size <= MAX_REGION_SIZE) {
            mach_vm_size_t offset = 0;
            while (offset < size && !all_targets_solved(targets, target_count)) {
                mach_vm_size_t want = size - offset;
                if (want > CHUNK_SIZE) want = CHUNK_SIZE;
                mach_vm_size_t got = 0;
                kr = mach_vm_read_overwrite(
                    task,
                    address + offset,
                    want,
                    (mach_vm_address_t)buffer,
                    &got
                );
                if (kr == KERN_SUCCESS && got > 0) {
                    process_chunk(task, (uint64_t)(address + offset), buffer, (size_t)got,
                                  targets, target_count, emitted, visited, pass);
                    scanned_bytes += (uint64_t)got;
                    if (scanned_bytes >= next_report) {
                        fprintf(stderr, "[scan_dbkey_mac] pass %d: 已扫描 %llu MB，已匹配 %zu/%zu 个库\n",
                                pass,
                                (unsigned long long)(scanned_bytes / (1024ULL * 1024ULL)),
                                count_solved_targets(targets, target_count),
                                target_count);
                        fflush(stderr);
                        next_report = scanned_bytes + PROGRESS_STEP_BYTES;
                    }
                    if (offset + got >= size) break;
                    mach_vm_size_t step = (got > CHUNK_OVERLAP) ? (got - CHUNK_OVERLAP) : got;
                    offset += step;
                } else {
                    /* 2MB 大块遇到守卫页/未映射页时降级按 64KB 子块读取，不丢弃整段内存 */
                    mach_vm_size_t sub_end = offset + want;
                    mach_vm_size_t sub_off = offset;
                    while (sub_off < sub_end && !all_targets_solved(targets, target_count)) {
                        mach_vm_size_t swant = sub_end - sub_off;
                        if (swant > SUB_CHUNK_SIZE) swant = SUB_CHUNK_SIZE;
                        mach_vm_size_t sgot = 0;
                        kern_return_t skr = mach_vm_read_overwrite(
                            task,
                            address + sub_off,
                            swant,
                            (mach_vm_address_t)buffer,
                            &sgot
                        );
                        if (skr == KERN_SUCCESS && sgot > 0) {
                            process_chunk(task, (uint64_t)(address + sub_off), buffer, (size_t)sgot,
                                          targets, target_count, emitted, visited, pass);
                            scanned_bytes += (uint64_t)sgot;
                        }
                        sub_off += swant;
                    }
                    if (sub_end >= size) break;
                    offset = (sub_end > CHUNK_OVERLAP) ? (sub_end - CHUNK_OVERLAP) : sub_end;
                }
            }
        }

        if (size == 0 || address + size < address) break;
        /*
         * Keep the current recursion depth while advancing leaf regions.
         * Resetting to depth=0 here re-enters the same parent submap on
         * modern macOS, repeatedly returning its first child region and
         * spinning forever. mach_vm_region_recurse advances out of nested
         * submaps when called again at the same depth after address += size.
         */
        address += size;
    }
    if (scanned_bytes > 0) {
        fprintf(stderr, "[scan_dbkey_mac] pass %d 完成：共扫描 %llu MB，命中 %zu 把密钥（覆盖 %zu/%zu 个库）\n",
                pass,
                (unsigned long long)(scanned_bytes / (1024ULL * 1024ULL)),
                emitted->count,
                count_solved_targets(targets, target_count),
                target_count);
        fflush(stderr);
    }
}

static int run_file_mode(const char *dump_path, DbTarget *targets, size_t target_count) {
    FILE *fp = fopen(dump_path, "rb");
    if (!fp) {
        fprintf(stderr, "cannot open dump file\n");
        return 1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 1;
    }
    long fsize = ftell(fp);
    if (fsize <= 0) {
        fclose(fp);
        return 3;
    }
    rewind(fp);
    uint8_t *buffer = malloc((size_t)fsize);
    if (!buffer) {
        fclose(fp);
        return 1;
    }
    size_t got = fread(buffer, 1, (size_t)fsize, fp);
    fclose(fp);

    KeySet emitted;
    emitted.count = 0;
    PtrSet visited;
    visited.count = 0;

    scan_masked_records(buffer, got, targets, target_count, &emitted);
    if (!all_targets_solved(targets, target_count)) {
        scan_plaintext_records(buffer, got, targets, target_count, &emitted);
    }
    if (!all_targets_solved(targets, target_count)) {
        scan_salt_neighborhoods(MACH_PORT_NULL, 0, buffer, got, targets, target_count, &emitted, &visited);
    }

    free(buffer);
    return emitted.count > 0 ? 0 : 3;
}

int main(int argc, char **argv) {
    init_tables();
    if (argc < 2) {
        fprintf(stderr, "usage: scan_dbkey_mac [--ro-fallback] <pid> [db_path ...]\n");
        return 2;
    }

    if (strcmp(argv[1], "--file") == 0) {
        if (argc < 3) {
            fprintf(stderr, "usage: scan_dbkey_mac --file <dump_path> [db_path ...]\n");
            return 2;
        }
        DbTarget *targets = NULL;
        size_t target_count = load_targets(3, argc, argv, &targets);
        int rc = run_file_mode(argv[2], targets, target_count);
        free(targets);
        return rc;
    }

    int include_ro_fallback = 0;
    int pid_index = 1;
    if (strcmp(argv[1], "--ro-fallback") == 0) {
        include_ro_fallback = 1;
        pid_index = 2;
    }
    if (argc <= pid_index) {
        fprintf(stderr, "usage: scan_dbkey_mac [--ro-fallback] <pid> [db_path ...]\n");
        return 2;
    }

    int pid = atoi(argv[pid_index]);
    if (pid <= 0) {
        fprintf(stderr, "invalid pid\n");
        return 2;
    }

    DbTarget *targets = NULL;
    size_t target_count = load_targets(pid_index + 1, argc, argv, &targets);

    mach_port_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "task_for_pid failed: %d (请确认已关闭 SIP 并以管理员权限运行)\n", kr);
        free(targets);
        return 1;
    }

    uint8_t *buffer = malloc(CHUNK_SIZE);
    if (!buffer) {
        free(targets);
        return 1;
    }

    KeySet emitted;
    emitted.count = 0;
    PtrSet visited;
    visited.count = 0;

    walk_process_regions(task, buffer, targets, target_count, &emitted, &visited, 1, 0);
    if (!all_targets_solved(targets, target_count) && has_unsolved_salt_addrs(targets, target_count)) {
        walk_process_regions(task, buffer, targets, target_count, &emitted, &visited, 2, 0);
    }
    /*
     * Read-only non-executable mappings are a very expensive fallback on
     * current macOS. The normal GUI extraction intentionally stops after the
     * writable-memory passes so keys already found are returned promptly.
     * Callers may opt in for a targeted retry with --ro-fallback.
     */
    if (include_ro_fallback && !all_targets_solved(targets, target_count)) {
        walk_process_regions(task, buffer, targets, target_count, &emitted, &visited, 3, 1);
    }

    free(buffer);
    free(targets);
    return emitted.count > 0 ? 0 : 3;
}
