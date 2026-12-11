ARG BOTRANGE_IMAGE=botrange:dev
FROM ${BOTRANGE_IMAGE}
ENTRYPOINT ["/usr/local/bin/botrange", "internal", "model-controller-fixture"]
