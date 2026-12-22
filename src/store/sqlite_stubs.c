/*
 * Stubs for unreachable SQLite Lemon-parser action callbacks when building the
 * upstream sqlite3.c amalgamation with SQLITE_OMIT_REINDEX, SQLITE_OMIT_ANALYZE,
 * and SQLITE_OMIT_VIEW.
 *
 * src/store/store.cpp runs only fixed SQL. The queries of Code Mode run in a
 * database of their own, see src/store/query_engine.cpp.
 */
void sqlite3Reindex(void* pParse, void* pName1, void* pName2) { (void)pParse; (void)pName1; (void)pName2; }
void sqlite3Analyze(void* pParse, void* pName1, void* pName2) { (void)pParse; (void)pName1; (void)pName2; }
void sqlite3CreateView(void* a, void* b, void* c, void* d, void* e, void* f, int g, int h) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h;
}
