/* Read only wallet record names from a private copy mounted inside bubblewrap.
 * No wallet value (private key, encrypted blob, note or tx body) is requested.
 * Output goes to the checker over a pipe, never to a public service. */
#include <db.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static int emit(char type, const unsigned char *b, size_t n)
{
    return putchar(type) != EOF && fwrite(b, 1, n, stdout) == n;
}

static int record(const unsigned char *k, size_t n, unsigned *matches)
{
    if (!n)
        return 0;
    const size_t tag = k[0];
    if (tag + 1 > n)
        return 0;
    if (tag == 2 && !memcmp(k + 1, "tx", tag))
        return n == 35 && ++*matches <= 100000 && emit('T', k + 3, 32);

    if (!((tag == 3 && !memcmp(k + 1, "key", tag)) ||
          (tag == 4 && (!memcmp(k + 1, "wkey", tag) || !memcmp(k + 1, "ckey", tag)))))
        return 1; /* Ignore watches, scripts, contacts, key metadata and settings. */

    if (n <= tag + 2 || ++*matches > 100000)
        return 0;
    const size_t len = k[tag + 1];
    const unsigned char *pub = k + tag + 2;
    if (n != tag + 2 + len ||
        !((len == 33 && (pub[0] == 2 || pub[0] == 3)) || (len == 65 && pub[0] == 4)))
        return 0;
    unsigned char sha[32], digest[20];
    unsigned size;
    return EVP_Digest(pub, len, sha, &size, EVP_sha256(), NULL) && size == sizeof(sha) &&
           EVP_Digest(sha, sizeof(sha), digest, &size, EVP_ripemd160(), NULL) &&
           size == sizeof(digest) && emit('K', digest, sizeof(digest));
}

static int limit(int what, rlim_t value)
{
    struct rlimit setting = {value, value};
    return setrlimit(what, &setting) == 0;
}

int main(void)
{
    DB *db = NULL;
    DBC *cursor = NULL;
    int ok = 0;
    if (isatty(STDOUT_FILENO) || !limit(RLIMIT_CORE, 0) || !limit(RLIMIT_CPU, 20) ||
        !limit(RLIMIT_AS, 256UL << 20) || !limit(RLIMIT_NOFILE, 24) ||
        db_create(&db, NULL, 0) != 0)
        return 1;

    if (db->open(db, NULL, "/backup", "main", DB_BTREE, DB_RDONLY | DB_NOMMAP, 0) == 0 &&
        db->cursor(db, NULL, &cursor, 0) == 0) {
        DBT key = {0};
        DBT value = {0};
        value.flags = DB_DBT_PARTIAL;
        value.doff = value.dlen = 0;
        unsigned matches = 0;
        for (unsigned i = 0; i < 500000; ++i) {
            int rc = cursor->get(cursor, &key, &value, DB_NEXT);
            if (rc == DB_NOTFOUND) {
                ok = 1;
                break;
            }
            if (rc || value.size != 0 || !record(key.data, key.size, &matches))
                break;
        }
        if (cursor->close(cursor))
            ok = 0;
    }
    if (db->close(db, 0) || fflush(stdout))
        ok = 0;
    return !ok;
}
