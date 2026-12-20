/* Test-only Berkeley DB generator. All values are inert canaries. */
#include <db.h>
#include <stdlib.h>
#include <string.h>

static void add(DB *db, const void *name, size_t length)
{
    DBT key = {0}, data = {0};
    char canary[] = "PRIVATE VALUE MUST NEVER BE RETURNED";
    key.data = (void *)name;
    key.size = length;
    data.data = canary;
    data.size = sizeof(canary);
    if (db->put(db, NULL, &key, &data, DB_NOOVERWRITE))
        exit(1);
}

int main(int argc, char **argv)
{
    DB *db;
    if (argc != 3 || db_create(&db, NULL, 0) ||
        db->open(db, NULL, argv[1], "main", DB_BTREE, DB_CREATE | DB_EXCL, 0600))
        return 1;
    unsigned char tx[35] = {2, 't', 'x'};
    unsigned char pub[38] = {3, 'k', 'e', 'y', 33, 2};
    unsigned char encrypted[39] = {4, 'c', 'k', 'e', 'y', 33, 3};
    unsigned char legacy[71] = {4, 'w', 'k', 'e', 'y', 65, 4};
    for (unsigned i = 0; i < 32; i++)
        tx[3 + i] = i;
    add(db, tx, sizeof(tx));
    add(db, "\005watch", 6);
    add(db, "\004mkey", 5);
    if (strcmp(argv[2], "watch") != 0) {
        add(db, pub, sizeof(pub));
        add(db, encrypted, sizeof(encrypted));
        add(db, legacy, sizeof(legacy));
    }
    if (!strcmp(argv[2], "invalid"))
        add(db, pub, sizeof(pub) - 1);
    return db->close(db, 0) != 0;
}
