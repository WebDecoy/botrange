FROM botrange:dev
ENTRYPOINT ["/usr/local/bin/botrange", "internal", "adapter-fixture"]
CMD ["--listen", "0.0.0.0:8082"]
