
/* Simulate thread death before worker_entry without exiting under loader lock.
 * Appended after generated code, so only the bridge's CreateThread is affected. */
static DWORD WINAPI exit_before_entry(void *arg)
{
    (void)arg;
    fputs("fixture: thread exited before worker entry\n", stderr);
    return 1;
}
#define CreateThread(attrs, stack, entry, arg, flags, tid) \
    CreateThread(attrs, stack, GetFileAttributesW(L"Z:\\app\\early") == INVALID_FILE_ATTRIBUTES \
                 ? (entry) : exit_before_entry, arg, flags, tid)
