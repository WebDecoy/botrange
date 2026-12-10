ARG BOTRANGE_IMAGE=botrange:dev
FROM ${BOTRANGE_IMAGE}
ENTRYPOINT ["/usr/local/bin/botrange", "internal", "challenge-adapter-fixture", "--listen", "0.0.0.0:8084"]
