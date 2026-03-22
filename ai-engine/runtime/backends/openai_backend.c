#include "openai_backend.h"
#include <arpa/inet.h>
#include <curl/curl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OPENAI_URL "https://api.openai.com/v1/chat/completions"
#define MODEL "gpt-4o-mini"

static char api_key[256] = {0};

struct memory {
  char buffer[8192];
  size_t size;
};

#include <arpa/inet.h>
#include <netdb.h>

static void resolve_domain(const char *ip, char *domain, size_t size) {
  struct sockaddr_in sa;
  char host[NI_MAXHOST];

  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  inet_pton(AF_INET, ip, &sa.sin_addr);

  if (getnameinfo((struct sockaddr *)&sa, sizeof(sa), host, sizeof(host), NULL,
                  0, 0) == 0) {
    snprintf(domain, size, "%.*s", (int)(size - 1), host);
  } else {
    snprintf(domain, size, "%s", "unknown");
  }
}

/* ---------------- RESPONSE PARSER ---------------- */

static void print_ai_message(char *json, const char *pod, const char *ns,
                             const char *p1, const char *p2) {
  char *start = NULL;

  /* Try standard format */
  start = strstr(json, "\"content\": \"");

  /* Fallback (no space) */
  if (!start)
    start = strstr(json, "\"content\":\"");

  /* Future-proof (if API changes again) */
  if (!start)
    start = strstr(json, "\"text\":\"");

  if (!start) {
    printf("[AI ERROR] Failed to parse response\n");
    printf("RAW: %s\n\n", json);
    return;
  }

  /* Move pointer to actual text */
  if (strncmp(start, "\"content\": \"", 12) == 0)
    start += strlen("\"content\": \"");
  else if (strncmp(start, "\"content\":\"", 11) == 0)
    start += strlen("\"content\":\"");
  else
    start += strlen("\"text\":\"");

  char *end = start;

  while (*end && !(*end == '"' && *(end - 1) != '\\'))
    end++;

  if (!*end)
    return;

  *end = '\0';

  printf("Event:\n");
  printf("Pod:%s\n", pod);
  printf("Namespace:%s\n", ns);
  printf("Data1:%s\n", p1);
  printf("Data2:%s\n", p2);

  printf("AI RESULT: %s\n\n", start);
}

/* ---------------- CURL WRITE ---------------- */

static size_t write_callback(void *contents, size_t size, size_t nmemb,
                             void *userp) {
  size_t total = size * nmemb;
  struct memory *mem = (struct memory *)userp;

  if (mem->size + total >= sizeof(mem->buffer) - 1)
    return 0;

  memcpy(mem->buffer + mem->size, contents, total);
  mem->size += total;
  mem->buffer[mem->size] = 0;

  return total;
}

/* ---------------- SANITIZE ---------------- */

static void sanitize(char *s) {
  for (; *s; s++) {
    if (*s == '\n' || *s == '\r')
      *s = ' ';
    if (*s == '"')
      *s = '\'';
  }
}

/* ---------------- LOAD API KEY ---------------- */

static void load_api_key() {
  /* 1️⃣ Environment variable */
  char *env_key = getenv("OPENAI_API_KEY");
  if (env_key && strlen(env_key) > 0) {
    snprintf(api_key, sizeof(api_key), "%.*s", (int)(sizeof(api_key) - 1),
             env_key);
    return;
  }

  /* 2️⃣ .env file */
  char *env_path = getenv("OPENAI_ENV_PATH");
  if (!env_path)
    env_path = "../.env";

  FILE *f = fopen(env_path, "r");
  if (!f) {
    perror("Failed to open .env file");
    exit(1);
  }

  char line[512];

  while (fgets(line, sizeof(line), f)) {

    line[strcspn(line, "\r\n")] = 0;

    if (strncmp(line, "OPENAI_API_KEY=", 15) == 0) {

      char *value = line + 15;

      while (*value == ' ' || *value == '\t')
        value++;

      snprintf(api_key, sizeof(api_key), "%.*s", (int)(sizeof(api_key) - 1),
               value);
    }
  }

  fclose(f);

  if (strlen(api_key) == 0) {
    fprintf(stderr, "OPENAI_API_KEY not found\n");
    exit(1);
  }
}

/* ---------------- COMMON REQUEST ---------------- */

static int send_openai_request(const char *system_msg, const char *user_prompt,
                               const char *pod, const char *ns, const char *p1,
                               const char *p2) {
  if (api_key[0] == 0)
    load_api_key();

  CURL *curl;
  CURLcode res;

  char json[4096];

  snprintf(json, sizeof(json),
           "{"
           "\"model\":\"%s\","
           "\"messages\":["
           "{\"role\":\"system\",\"content\":\"%s\"},"
           "{\"role\":\"user\",\"content\":\"%s\"}"
           "]"
           "}",
           MODEL, system_msg, user_prompt);

  struct memory chunk = {.size = 0};

  curl = curl_easy_init();
  if (!curl)
    return -1;

  char auth_header[512];
  snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s",
           api_key);

  struct curl_slist *headers = NULL;
  headers = curl_slist_append(headers, "Content-Type: application/json");
  headers = curl_slist_append(headers, auth_header);

  curl_easy_setopt(curl, CURLOPT_URL, OPENAI_URL);
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json);

  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &chunk);

  res = curl_easy_perform(curl);

  if (res != CURLE_OK) {
    fprintf(stderr, "OpenAI request failed: %s\n", curl_easy_strerror(res));
    curl_easy_cleanup(curl);
    return -1;
  }

  print_ai_message(chunk.buffer, pod, ns, p1, p2);

  curl_easy_cleanup(curl);

  return 0;
}

/* ---------------- FILE / LSM ANALYSIS ---------------- */

int openai_analyze(const char *pod, const char *ns, const char *process,
                   const char *file) {
  char prompt[1024];

  snprintf(
      prompt, sizeof(prompt),
      "Analyze this Kubernetes runtime event and respond in ONE LINE ONLY.\n"
      "Format:\n"
      "SUSPICIOUS: reason\n"
      "or\n"
      "NORMAL: reason\n\n"
      "Event -> Pod:%s Namespace:%s Process:%s File:%s",
      pod, ns, process, file);

  sanitize(prompt);

  return send_openai_request("You are a Kubernetes runtime security AI.",
                             prompt, pod, ns, process, file);
}

/* ---------------- NETWORK ANALYSIS ---------------- */

int openai_analyze_network(const char *pod, const char *ns, const char *dst_ip,
                           int port, int proto) {
  char prompt[2048];
  char domain[128];

  /* 🔥 Resolve domain here */
  resolve_domain(dst_ip, domain, sizeof(domain));

  snprintf(
      prompt, sizeof(prompt),
      "You are a Kubernetes network security analyzer.\n"
      "Your goal is to explain network traffic in clear, accurate human "
      "terms.\n\n"

      "Instructions:\n"
      "- Identify whether traffic is INTERNAL (cluster) or EXTERNAL "
      "(internet)\n"
      "- If IP is private (10.x.x.x, 172.16-31.x.x, 192.168.x.x), treat it as "
      "INTERNAL\n"
      "- INTERNAL traffic on port 53 should be identified as 'Internal DNS "
      "(CoreDNS)', NOT Google or Cloudflare\n"
      "- For EXTERNAL traffic, infer provider from IP patterns (Google, "
      "Cloudflare, AWS, etc)\n"
      "- If unsure, say 'External Service' instead of guessing wrong provider\n"
      "- Explain what the service does in simple terms\n"
      "- Clearly classify as NORMAL or SUSPICIOUS\n"
      "- Keep response to MAX 1-2 short lines\n\n"

      "Format STRICTLY:\n"
      "NORMAL: <provider/service> — <what it is + why safe>\n"
      "or\n"
      "SUSPICIOUS: <reason>\n\n"

      "Context:\n"
      "- 10.x.x.x, 172.16-31.x.x, 192.168.x.x = internal cluster/service "
      "traffic\n"
      "- Port 53 = DNS (internal CoreDNS if private IP)\n"
      "- Port 80 = HTTP (web traffic)\n"
      "- Port 443 = HTTPS (secure web traffic)\n"
      "- 142.250.x.x and 172.217.x.x = likely Google\n"
      "- 104.x.x.x and 172.64.x.x = likely Cloudflare\n"
      "- Unknown external IP + unusual port = suspicious\n\n"

      "Event:\n"
      "Pod:%s\n"
      "Namespace:%s\n"
      "IP:%s\n"
      "Port:%d\n"
      "Protocol:%d\n\n"

      "Important:\n"
      "- NEVER label internal IP traffic as Google or Cloudflare\n"
      "- Prefer correct classification over guessing\n"
      "- Do NOT output vague words like 'service'\n"
      "- Be confident, specific, and concise\n",
      pod, ns, dst_ip, port, proto);
  sanitize(prompt);

  return send_openai_request("You are a Kubernetes network security AI.",
                             prompt, pod, ns, domain, dst_ip);
}
