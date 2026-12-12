# Acceptable use policy

BotRange is for testing systems that you own or are explicitly authorized to test.

You must not use BotRange against third-party services without written authorization, in breach of service terms, with real credential lists, with real payment instruments, for volumetric denial of service, or to obtain data you are not authorized to access.

The open-source CLI does not require DNS records, hosted verification files, or a published ownership proof. Operators remain responsible for obtaining authorization and selecting the agreed target scope and limits. The optional `botrange verify` command can record domain control for deployments that need it; domain control is not a substitute for authorization. A hosted product may enforce verification separately at its service boundary.

Account-abuse fixtures must use synthetic accounts and synthetic credentials. Payment fixtures must use synthetic tokens accepted only by the local reference target. BotRange does not bundle CAPTCHA solvers.

Findings involving a third-party detector should follow the disclosure process in [SECURITY.md](SECURITY.md).

This wording is an engineering draft. Counsel review is a required private-alpha launch gate and remains outstanding. Do not present this file as legal advice or as completed counsel approval.
