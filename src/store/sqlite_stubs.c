/*
 * Stubs for unreachable SQLite Lemon-parser action callbacks when building the
 * upstream sqlite3.c amalgamation with SQLITE_OMIT_VACUUM, SQLITE_OMIT_ATTACH,
 * SQLITE_OMIT_REINDEX, SQLITE_OMIT_ANALYZE, SQLITE_OMIT_VIRTUALTABLE,
 * SQLITE_OMIT_ALTERTABLE, and SQLITE_OMIT_VIEW.
 *
 * Proteus only runs fixed schema & CRUD SQL in src/store/store.cpp (no user SQL).
 */
#include <strings.h>

int sqlite3DbIsNamed(void* db, int iDb, const char* zName) {
    (void)db;
    if (!zName) return 0;
    if (iDb == 0) return strcasecmp(zName, "main") == 0;
    if (iDb == 1) return strcasecmp(zName, "temp") == 0;
    return 0;
}

void sqlite3PagerClearCache(void* pPager) { (void)pPager; }
void sqlite3Vacuum(void* pParse, void* pNm, void* pInto) { (void)pParse; (void)pNm; (void)pInto; }
void sqlite3Attach(void* pParse, void* pFn, void* pDb, void* pKey) { (void)pParse; (void)pFn; (void)pDb; (void)pKey; }
void sqlite3Detach(void* pParse, void* pDb) { (void)pParse; (void)pDb; }
void sqlite3Reindex(void* pParse, void* pName1, void* pName2) { (void)pParse; (void)pName1; (void)pName2; }
void sqlite3Analyze(void* pParse, void* pName1, void* pName2) { (void)pParse; (void)pName1; (void)pName2; }
void sqlite3CreateView(void* a, void* b, void* c, void* d, void* e, void* f, int g, int h) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h;
}
void sqlite3AlterRenameTable(void* a, void* b, void* c) { (void)a; (void)b; (void)c; }
void sqlite3AlterFinishAddColumn(void* a, void* b) { (void)a; (void)b; }
void sqlite3AlterBeginAddColumn(void* a, void* b) { (void)a; (void)b; }
void sqlite3AlterDropColumn(void* a, void* b, const void* c) { (void)a; (void)b; (void)c; }
void sqlite3AlterRenameColumn(void* a, void* b, void* c, void* d) { (void)a; (void)b; (void)c; (void)d; }
void sqlite3AlterDropConstraint(void* a, void* b, void* c) { (void)a; (void)b; (void)c; }
void sqlite3AlterSetNotNull(void* a, void* b, void* c, int d) { (void)a; (void)b; (void)c; (void)d; }
void sqlite3AlterAddConstraint(void* a, void* b, void* c, void* d) { (void)a; (void)b; (void)c; (void)d; }
void sqlite3VtabFinishParse(void* a, void* b) { (void)a; (void)b; }
void sqlite3VtabBeginParse(void* a, void* b, void* c, void* d, int e) { (void)a; (void)b; (void)c; (void)d; (void)e; }
void sqlite3VtabArgInit(void* a) { (void)a; }
void sqlite3VtabArgExtend(void* a, void* b) { (void)a; (void)b; }
