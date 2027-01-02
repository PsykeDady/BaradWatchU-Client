/* AppRun: a static program, not a script, so it needs nothing from the host.
 *   FILE.AppImage              tray companion (also: autostart enable|disable|status, --version)
 *   FILE.AppImage agent ARGS   baradwatchu-agent ARGS
 */
#define _GNU_SOURCE
#include <libgen.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char self[PATH_MAX], path[PATH_MAX + 64];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    int agent = argc > 1 && strcmp(argv[1], "agent") == 0;
    if (n < 0) { perror("AppRun"); return 1; }
    self[n] = 0;
    snprintf(path, sizeof path, "%s/usr/bin/baradwatchu-%s", dirname(self), agent ? "agent" : "tray");
    argv += agent;
    argv[0] = path;
    execv(path, argv);
    perror(path);
    return 1;
}
