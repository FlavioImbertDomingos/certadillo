# Kubernetes schemas for kubeconform

`scripts/check-deploy.sh` validates the Helm chart against these files, so the
check does not depend on downloading schemas during CI.

They come from https://github.com/yannh/kubernetes-json-schema at commit
d1c4696e4196b30341bd6831f1eaead0585ce936, directory `v1.31.0-standalone-strict`.
When the chart uses a new kind, or the Kubernetes version in the script
changes, add or refresh the matching files from that repository.
