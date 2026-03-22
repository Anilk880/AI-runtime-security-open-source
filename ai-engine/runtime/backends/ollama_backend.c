#include <ctype.h>
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
  size_t total = size * nmemb;
  char *data = (char *)ptr;

  char *start = strstr(data, "\"response\":\"");
  if (!start)
    return total;

  start += 12;

  char *end = strchr(start, '"');
  if (!end)
    return total;

  char response[128] = {0};
  int len = end - start;
  if (len > 120)
    len = 120;

  strncpy(response, start, len);

  /* lowercase */
  for (int i = 0; response[i]; i++)
    response[i] = tolower(response[i]);

  /* classify */
  if (strstr(response, "susp"))
    printf("AI response: suspicious\n");
  else if (strstr(response, "normal"))
    printf("AI response: normal\n");
  else
    printf("AI response: unknown (%s)\n", response);

  return total;
}

int ollama_analyze(const char *pod, const char *ns, const char *process,
                   const char *file) {
  CURL *curl = curl_easy_init();
  if (!curl)
    return -1;

  char json[1024];

  snprintf(json, sizeof(json),
           "{\"model\":\"tinyllama\",\"stream\":false,"
           "\"prompt\":\"You are a security classifier. "
           "Event: process %s opened %s in pod %s namespace %s. "
           "Respond with exactly one word: suspicious or normal.\","
           "\"options\":{\"num_predict\":10,\"temperature\":0}}",
           process, file, pod, ns);

  curl_easy_setopt(curl, CURLOPT_URL, "http://localhost:11434/api/generate");

  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json);

  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);

  printf("AI request sent\n");

  curl_easy_perform(curl);

  curl_easy_cleanup(curl);

  return 0;
}
