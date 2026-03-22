#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#include "ml_backend.h"

static int to_ml[2];
static int from_ml[2];
static pid_t ml_pid;

void ml_backend_init() {
    if (pipe(to_ml) < 0 || pipe(from_ml) < 0) {
        perror("[ml_backend] pipe failed");
        exit(1);
    }

    ml_pid = fork();

    if (ml_pid == 0) {
        dup2(to_ml[0], STDIN_FILENO);
        dup2(from_ml[1], STDOUT_FILENO);

        close(to_ml[1]);
        close(from_ml[0]);

        execlp("python3", "python3", "ai-engine/ml/detect.py", NULL);
        perror("[ml_backend] exec failed");
        exit(1);
    }

    close(to_ml[0]);
    close(from_ml[1]);

    printf("[ml_backend] started\n");
}

int ml_analyze(const char *pod,
               int file_access,
               int net,
               int exec,
               int sensitive) {

    dprintf(to_ml[1],
        "{\"file_access\":%d,\"net\":%d,\"exec\":%d,\"sensitive_file\":%d,\"pod\":\"%s\"}\n",
        file_access, net, exec, sensitive, pod);

    char buffer[256];
    int n = read(from_ml[0], buffer, sizeof(buffer)-1);

    if (n <= 0) return 0;

    buffer[n] = '\0';

    if (strstr(buffer, "HIGH ALERT"))
        return 2;

    if (strstr(buffer, "MEDIUM ALERT"))
        return 1;

    return 0;
}


float ml_get_score(const char *pod,
                   int file_access,
                   int net,
                   int exec,
                   int sensitive,
                   int *rule_flag)
{
    dprintf(to_ml[1],
        "{\"file_access\":%d,\"net\":%d,\"exec\":%d,\"sensitive_file\":%d,\"pod\":\"%s\"}\n",
        file_access, net, exec, sensitive, pod);

    char buffer[256];
    int n = read(from_ml[0], buffer, sizeof(buffer) - 1);

    if (n <= 0)
        return 0.0;

    buffer[n] = '\0';

    /*
     * Expected:
     * MEDIUM ALERT|pod|0.166|rule=1
     */

    float score = 0.0;
    *rule_flag = 0;

    /* Extract score (third field) */
    char *first = strchr(buffer, '|');
    char *second = first ? strchr(first + 1, '|') : NULL;

    if (second) {
        score = atof(second + 1);
    }

    /* Extract rule flag */
    if (strstr(buffer, "rule=1"))
        *rule_flag = 1;

    return score;
}

