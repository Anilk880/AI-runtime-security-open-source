#!/bin/bash

set -e

ACTION=$1

if [ "$ACTION" = "deploy" ]; then

echo "[+] Deploying TinyLlama AI service..."

kubectl apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: tinyllama
spec:
  replicas: 1
  selector:
    matchLabels:
      app: tinyllama
  template:
    metadata:
      labels:
        app: tinyllama
    spec:
      containers:
      - name: tinyllama
        image: ollama/ollama:latest
        ports:
          - containerPort: 11434
        resources:
          limits:
            cpu: "2"
            memory: "3Gi"
          requests:
            cpu: "1"
            memory: "1Gi"
        volumeMounts:
          - name: ollama-data
            mountPath: /root/.ollama
      volumes:
        - name: ollama-data
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: tinyllama
spec:
  selector:
    app: tinyllama
  ports:
    - port: 11434
      targetPort: 11434
EOF

echo "[+] Waiting for TinyLlama pod..."

kubectl rollout status deployment/tinyllama

POD=$(kubectl get pod -l app=tinyllama -o jsonpath="{.items[0].metadata.name}")

echo "[+] Downloading TinyLlama model..."

kubectl exec $POD -- ollama pull tinyllama

echo "[+] TinyLlama ready."
echo "AI endpoint: http://tinyllama:11434"

fi


if [ "$ACTION" = "remove" ]; then

echo "[+] Removing TinyLlama AI service..."

kubectl delete deployment tinyllama --ignore-not-found
kubectl delete service tinyllama --ignore-not-found

echo "[+] TinyLlama removed."

fi
