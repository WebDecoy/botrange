"""Run a synthetic store in memory and emit observations independently of policy.json."""
import argparse
from html.parser import HTMLParser
import json


class Invitation:
    def __init__(self):
        self.consumed = False
        self.session = False

    def visit(self, confirm=False):
        if not confirm or self.consumed:
            return False
        self.consumed = self.session = True
        return True


class ProductHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.facts = {}

    def handle_starttag(self, tag, attrs):
        if tag == "data":
            values = dict(attrs)
            self.facts[values["id"]] = values["value"]


def product_views(broken):
    context = dict(item="ticket", role="guest", revision="r1")
    product = dict(price_minor="2500", currency="USD", unit="seat",
                   availability="available", restriction="one_per_guest")
    html = "".join(f'<data id="{k}" value="{v}">{v}</data>' for k, v in product.items())
    if broken:
        product.update(price_minor="2000", staff_note="synthetic")
    markdown = "\n".join(f"- {k}: {v}" for k, v in product.items())

    parser = ProductHTML()
    parser.feed(html)
    parser.close()
    fields = dict(line[2:].split(": ", 1) for line in markdown.splitlines())
    return dict(html=dict(context=context, facts=parser.facts),
                markdown=dict(context=context, facts=fields))


def visit(case, purpose, identity, broken):
    outcome = "served"
    if purpose == "ai-training":
        outcome = "blocked"
    elif identity == "unverified" or (broken and purpose == "monitor"):
        outcome = "challenged"
    result = dict(id=case, purpose=purpose, identity=identity, outcome=outcome)
    if purpose in ("link-preview", "email-scanner"):
        invite = Invitation()
        invite.visit(confirm=broken and purpose == "email-scanner")
        before = dict(session_created=invite.session, consumed=invite.consumed)
        result["invitation"] = dict(**before, user_confirmed=invite.visit(confirm=True))
    if purpose == "agent-reader":
        result.update(product_views(broken))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broken", action="store_true", help="introduce three regressions")
    args = parser.parse_args()
    clients = [
        ("index", "ai-search", "verified"),
        ("train", "ai-training", "verified"),
        ("read", "user-retrieval", "verified"),
        ("shopping", "ai-shopping", "verified"),
        ("shopping-unverified", "ai-shopping", "unverified"),
        ("browser", "browser-agent", "declared"),
        ("unfurl", "link-preview", "declared"),
        ("scan", "email-scanner", "declared"),
        ("uptime", "monitor", "verified"),
        ("regression", "qa-browser", "declared"),
        ("mobile", "mobile-client", "declared"),
        ("catalog", "agent-reader", "verified"),
    ]
    print(json.dumps(dict(schema="coverage-observations.v1", suite="store-v1",
                          source="synthetic", observations=[
                              visit(*client, args.broken) for client in clients
                          ]), indent=2))


if __name__ == "__main__":
    main()
