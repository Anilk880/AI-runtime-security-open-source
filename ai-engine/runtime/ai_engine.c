#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "ai_engine.h"
#include "backends/ml_backend.h"

#ifdef USE_OPENAI
#include "backends/openai_backend.h"
#else
#include "backends/ollama_backend.h"
#endif

/* ---------------- RULE MATCH ---------------- */

static int match_rule(const char *value, const char *target) {
    if (!value || !target) return 0;
    return strstr(value, target) != NULL;
}

/* ---------------- APPLY RULES ---------------- */

static void apply_ai_rules(const char *process, const char *file,
                          int *exec, int *sensitive) {

    FILE *fp = fopen("rules/test.rule", "r");
    if (!fp) return;

    char line[128];

    while (fgets(line, sizeof(line), fp)) {

        if (strncmp(line, "match=", 6) == 0) {
            char *val = strchr(line, '=') + 1;
            val[strcspn(val, "\n")] = 0;

            /* process-based match */
            if (match_rule(process, val)) {
                if (!strcmp(val, "bash") || !strcmp(val, "sh"))
                    *exec = 1;
            }

            /* file-based match */
            if (match_rule(file, val)) {
                if (!strcmp(val, "passwd"))
                    *sensitive = 1;
            }
        }
    }

    fclose(fp);
}

/* ---------------- INIT ---------------- */

void ai_init() {
    ml_backend_init();
}

/* ---------------- FILE ANALYSIS ---------------- */

int ai_analyze(const char *pod, const char *ns, const char *process,
               const char *file) {

    int file_access = 1;
    int net = 0;
    int exec = 0;
    int sensitive = 0;

    /* Rule-driven feature extraction */
    apply_ai_rules(process, file, &exec, &sensitive);

    /* ML inference */
    int ml_result = ml_analyze(pod, file_access, net, exec, sensitive);

 //   printf("[DEBUG ML INPUT] f=%d n=%d e=%d s=%d\n", file_access, net, exec, sensitive);

    if (ml_result > 0) {
        printf("[AI ML ALERT] pod=%s level=%d file=%s\n",
               pod, ml_result, file);
        return ml_result;
    }

/* fallback to LLM */
#ifdef USE_OPENAI
//    return openai_analyze(pod, ns, process, file);
#else
//    return ollama_analyze(pod, ns, process, file);
#endif
	return 0;
}

/* ---------------- NETWORK ---------------- */

int ai_analyze_network(const char *pod, const char *ns, const char *dst_ip,
                       int port, int proto) {
#ifdef USE_OPENAI
    return openai_analyze_network(pod, ns, dst_ip, port, proto);
#else
    return ollama_analyze_network(pod, ns, dst_ip, port, proto);
#endif
}

float ai_get_score(const char *pod, const char *ns,
                   const char *process, const char *file,
                   int *rule_flag)
{
    int file_access = 1;
    int net = 0;
    int exec = 0;
    int sensitive = 0;

    apply_ai_rules(process, file, &exec, &sensitive);

    float score = ml_get_score(pod, file_access, net, exec, sensitive, rule_flag);

    return score;
}
