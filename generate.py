#!/usr/bin/env python3
"""Generate ru_ranges.rsc from RIPE NCC country resource data.

Security: every prefix is validated as a strict IPv4 network before
being written to the .rsc file, preventing command injection via
compromised API responses.
"""

import hashlib
import ipaddress
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

SETTINGS = Path("settings.txt")
OUTPUT = "ru_ranges.rsc"
OUTPUT_TIMEOUT = "ru_ranges_timeout.rsc"
SITE_OUTPUT = Path("ru-only-site.dat")
DOMAINS_OUTPUT = Path("ru_domains.rsc")
RELEASES = Path("releases")
TIMEOUT = 120
RETRIES = 3
RETRY_DELAY = 10
MIN_DOMAINS = 100
MAX_DOMAINS = 20000
PLAIN, REGEX, ROOT, FULL = 0, 1, 2, 3
RELEASE_RE = re.compile(r"^[0-9]{8}([0-9]{2})?$")
FULL_NAMES = {
    "ranges": "ru_ranges.rsc",
    "domains": "ru_domains.rsc",
    "site": "ru-only-site.dat",
    "timeout": "ru_ranges_timeout.rsc",
}

# Sanity bounds — RIPE RU typically returns ~11,000 prefixes
MIN_PREFIXES = 1000
MAX_PREFIXES = 50000




def validate_prefix(raw):
    """Validate and normalize a single IPv4 prefix.

    Returns the normalized prefix string (e.g. '1.2.3.0/24') or None if invalid.
    """
    if not isinstance(raw, str):
        return None

    # Reject anything with characters that can't be in a CIDR notation
    if any(c not in "0123456789./" for c in raw):
        return None

    try:
        net = ipaddress.IPv4Network(raw, strict=False)
    except (ipaddress.AddressValueError, ValueError):
        return None

    # Reject private/reserved ranges — RIPE should not return these
    if net.is_private or net.is_reserved or net.is_loopback or net.is_link_local:
        return None

    return str(net)


def fetch_prefixes(url):
    """Return validated public IPv4 prefixes from the configured RIPE resource list."""
    req = urllib.request.Request(url, headers={"User-Agent": "ru-ranges/1.0 (GitHub Actions)"})
    raw = None
    for attempt in range(1, RETRIES + 1):
        try:
            resp = urllib.request.urlopen(req, timeout=TIMEOUT)
            if resp.status != 200:
                raise Exception(f"HTTP {resp.status}")
            raw = resp.read()
            break
        except Exception as e:
            print(f"Attempt {attempt}/{RETRIES} failed: {e}", file=sys.stderr)
            if attempt < RETRIES:
                time.sleep(RETRY_DELAY)
    if raw is None:
        raise RuntimeError("Failed to fetch RIPE data after all retries")

    try:
        data = json.loads(raw)
        raw_prefixes = data["data"]["resources"]["ipv4"]
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise RuntimeError(f"Unexpected RIPE response: {error}") from error
    if not isinstance(raw_prefixes, list):
        raise RuntimeError("RIPE ipv4 field is not a list")

    prefixes = []
    skipped = []
    for raw_prefix in raw_prefixes:
        validated = validate_prefix(raw_prefix)
        if validated:
            prefixes.append(validated)
        else:
            skipped.append(repr(raw_prefix))
    if skipped:
        print(f"Skipped {len(skipped)} invalid entries: {', '.join(skipped[:10])}", file=sys.stderr)
    if not MIN_PREFIXES <= len(prefixes) <= MAX_PREFIXES:
        raise RuntimeError(f"Unexpected RIPE prefix count: {len(prefixes)}")
    return prefixes


def fetch_bytes(url):
    request = urllib.request.Request(url, headers={"User-Agent": "ru-ranges/1.0 (GitHub Actions)"})
    for attempt in range(1, RETRIES + 1):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                if response.status != 200:
                    raise RuntimeError(f"HTTP {response.status}")
                return response.read()
        except Exception as error:
            print(f"Attempt {attempt}/{RETRIES} failed for {url}: {error}", file=sys.stderr)
            if attempt < RETRIES:
                time.sleep(RETRY_DELAY)
    raise RuntimeError(f"failed to fetch {url}")


def ripe_source(url, path, line_number):
    """Read the country code from the RIPE resource parameter."""
    match = re.search(r"[?&]resource=([A-Za-z]{2})(?:&|$)", url)
    if match is None:
        raise ValueError(f"{path}:{line_number}: ripe URL has no resource country")
    return match.group(1).upper(), url


def load_settings(path):
    comment_prefix = ""
    ripe_sources = []
    geofeeds = []
    custom_prefixes = []
    geosites = []
    categories = []
    priorities = {}
    current_priority = 2
    custom_domains = []
    custom_exact = []
    suffixes = set()
    keep_full = set()
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) == 1:
            categories.append(parts[0])
            priorities[parts[0]] = current_priority
        elif len(parts) == 2 and parts[0] == "priority" and parts[1].isdigit():
            current_priority = int(parts[1])
        elif len(parts) == 2 and parts[0] == "comment-prefix":
            comment_prefix = parts[1]
        elif len(parts) == 2 and parts[0] == "ripe" and parts[1].startswith("https://"):
            ripe_sources.append(ripe_source(parts[1], path, line_number))
        elif len(parts) == 4 and parts[0] == "geofeed" and parts[3].startswith("https://"):
            geofeeds.append((parts[1], parts[2].upper(), parts[3]))
        elif len(parts) == 3 and parts[0] == "prefix":
            prefix = validate_prefix(parts[1])
            if prefix is None or any(character in parts[2] for character in " \\\r\n\t\""):
                raise ValueError(f"{path}:{line_number}: invalid permanent prefix")
            custom_prefixes.append((prefix, parts[2]))
        elif len(parts) == 3 and parts[0] == "geosite" and parts[2].startswith("https://"):
            geosites.append((parts[1], parts[2]))
        elif len(parts) == 2 and parts[0] in {"domain", "full"}:
            domain = valid_domain(parts[1])
            if domain is None:
                raise ValueError(f"{path}:{line_number}: invalid custom domain")
            (custom_domains if parts[0] == "domain" else custom_exact).append(domain)
        elif len(parts) == 2 and parts[0] == "suffix":
            suffixes.add(tuple(parts[1].lower().rstrip(".").split(".")))
        elif len(parts) == 2 and parts[0] == "keep-full":
            keep_full.add(parts[1].lower())
        else:
            raise ValueError(f"{path}:{line_number}: unsupported setting")
    if not comment_prefix:
        raise ValueError(f"{path} does not contain a comment prefix")
    if not ripe_sources:
        raise ValueError(f"{path} does not contain a ripe URL")
    if not geosites:
        raise ValueError(f"{path} does not contain geosite sources")
    if not categories:
        raise ValueError(f"{path} does not contain categories")
    return comment_prefix, ripe_sources, geofeeds, custom_prefixes, geosites, categories, priorities, custom_domains, custom_exact, suffixes, keep_full


def protobuf_fields(data):
    position = 0
    while position < len(data):
        key, position = protobuf_varint(data, position)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, position = protobuf_varint(data, position)
        elif wire == 1:
            position += 8
            continue
        elif wire == 2:
            size, position = protobuf_varint(data, position)
            value = data[position:position + size]
            position += size
        elif wire == 5:
            position += 4
            continue
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
        yield field, value


def protobuf_varint(data, position):
    value = shift = 0
    while position < len(data):
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, position
        shift += 7
    raise ValueError("truncated protobuf varint")


def decode_geosite(data, wanted=None):
    """Decode a geosite.dat payload into category -> [(kind, domain)]."""
    wanted_upper = None if wanted is None else {code.upper() for code in wanted}
    categories = {}
    for field, entry in protobuf_fields(data):
        if field != 1:
            continue
        code = ""
        domain_values = []
        for inner, value in protobuf_fields(entry):
            if inner == 1:
                code = value.decode()
            elif inner == 2:
                domain_values.append(value)
        if not code or (wanted_upper is not None and code.upper() not in wanted_upper):
            continue
        domains = []
        for value in domain_values:
            kind = PLAIN
            name = ""
            for domain_field, domain_value in protobuf_fields(value):
                if domain_field == 1:
                    kind = domain_value
                elif domain_field == 2:
                    name = domain_value.decode()
            domains.append((kind, name))
        categories[code] = domains
    return categories


def encode_varint(value):
    data = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        data.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(data)


def encode_field(field, value):
    if isinstance(value, int):
        return encode_varint((field << 3) | 0) + encode_varint(value)
    encoded = value.encode() if isinstance(value, str) else value
    return encode_varint((field << 3) | 2) + encode_varint(len(encoded)) + encoded


def encode_geosite(categories):
    """Encode category -> (root domains, exact domains) into geosite.dat."""
    entries = []
    for code in sorted(categories):
        roots, exact = categories[code]
        payload = bytearray(encode_field(1, code))
        for name in sorted(roots):
            payload.extend(encode_field(2, encode_field(1, ROOT) + encode_field(2, name)))
        for name in sorted(exact):
            payload.extend(encode_field(2, encode_field(1, FULL) + encode_field(2, name)))
        entries.append(encode_field(1, bytes(payload)))
    return b"".join(entries)


def valid_domain(value):
    name = value.strip().lower().rstrip(".")
    allowed = "abcdefghijklmnopqrstuvwxyz0123456789-._*"
    if "." not in name or len(name) > 253 or any(character not in allowed for character in name):
        return None
    labels = name.split(".")
    if not all(label and len(label) <= 63 and not label.startswith("-") and not label.endswith("-") for label in labels):
        return None
    return name


def build_site(geosites, categories, custom_domains, custom_exact, suffixes, keep_full):
    """Read every geosite completely before reducing or prioritizing names."""
    raw = {}
    for source, url in geosites:
        decoded = decode_geosite(fetch_bytes(url), categories)
        available = {code.upper(): code for code in decoded}
        for requested in categories:
            actual = available.get(requested.upper())
            if actual is None:
                continue
            roots, exact = raw.setdefault(actual, (set(), set()))
            root_count = exact_count = 0
            for kind, value in decoded[actual]:
                name = valid_domain(value)
                if not name:
                    continue
                if kind == ROOT:
                    roots.add(name)
                    root_count += 1
                elif kind == FULL:
                    exact.add(name)
                    exact_count += 1
            print(f"{source} {actual}: {root_count} root, {exact_count} full")
    collected = {}
    for code, (raw_roots, raw_exact) in raw.items():
        roots = {registered_domain(name, suffixes, keep_full) for name in raw_roots}
        exact = {name for name in raw_exact if not covered_by_root(name, roots)}
        collected[code] = (roots, exact)
    for domain in custom_domains:
        roots, exact = collected.setdefault("CUSTOM", (set(), set()))
        roots.add(registered_domain(domain, suffixes, keep_full))
    for domain in custom_exact:
        name = valid_domain(domain)
        if name:
            roots, exact = collected.setdefault("CUSTOM", (set(), set()))
            exact.add(name)
    for roots, exact in collected.values():
        covered = {name for name in exact if covered_by_root(name, roots)}
        exact.difference_update(covered)
    aggregate_roots = set()
    aggregate_exact = set()
    for roots, exact in collected.values():
        aggregate_roots.update(roots)
        aggregate_exact.update(exact)
    aggregate_covered = {
        name for name in aggregate_exact if covered_by_root(name, aggregate_roots)
    }
    aggregate_exact.difference_update(aggregate_covered)
    collected["ru-only"] = (aggregate_roots, aggregate_exact)
    print(f"ru-only: {len(aggregate_roots)} root, {len(aggregate_exact)} full")
    return collected


def domain_labels(name):
    """Split one domain on dots and reject an empty label."""
    labels = tuple(part for part in name.split(".") if part)
    if ".".join(labels) != name:
        raise ValueError(f"domain has an empty label: {name}")
    return labels


def covered_by_root(name, roots):
    """Match only complete labels after a dot, never text inside a label."""
    name_labels = domain_labels(name)
    return any(
        name_labels[-len(domain_labels(root)):] == domain_labels(root)
        and len(name_labels) > len(domain_labels(root))
        for root in roots
    )


def managed_comment(prefix, value):
    """Return one MikroTik comment using the configured prefix."""
    comment = f"{prefix}{value}"
    if not 1 <= len(comment) <= 64 or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-" for c in comment):
        raise RuntimeError(f"unsafe MikroTik comment: {comment}")
    return comment


def category_claims(name, collected):
    """Return every merged category that lists or covers one domain."""
    claims = []
    for code, (roots, exact) in collected.items():
        if code == "ru-only":
            continue
        if name in roots:
            claims.append((True, code))
        elif name in exact:
            claims.append((False, code))
        elif covered_by_root(name, roots):
            claims.append((True, code))
    return claims


def choose_dns_category(options, priorities):
    """Choose the lowest configured priority, then the first category name."""
    best = min(priorities.get(code, 2) for _match, code in options)
    pool = [item for item in options if priorities.get(item[1], 2) == best]
    codes = sorted({code for _match, code in pool})
    code = codes[0]
    match = any(flag for flag, item_code in pool if item_code == code)
    return match, code


def write_site_outputs(collected, comment_prefix, priorities):
    SITE_OUTPUT.write_bytes(encode_geosite(collected))
    decoded = decode_geosite(SITE_OUTPUT.read_bytes())
    if set(decoded) != set(collected):
        raise RuntimeError("custom geosite roundtrip changed categories")
    rows_by_name = {}
    for code in sorted(collected):
        roots, exact = collected[code]
        decoded_roots = {name for kind, name in decoded[code] if kind == ROOT}
        decoded_exact = {name for kind, name in decoded[code] if kind == FULL}
        if decoded_roots != roots or decoded_exact != exact:
            raise RuntimeError(f"custom geosite roundtrip mismatch in {code}")
        if code == "ru-only":
            continue
        for name in roots | exact:
            rows_by_name.setdefault(name, category_claims(name, collected))
    rows = [
        (name, *choose_dns_category(options, priorities))
        for name, options in sorted(rows_by_name.items())
    ]
    if not MIN_DOMAINS <= len(rows) <= MAX_DOMAINS:
        raise RuntimeError(f"domain count {len(rows)} is outside {MIN_DOMAINS}..{MAX_DOMAINS}")
    DOMAINS_OUTPUT.write_text(wrap_anchor(DOMAINS_OUTPUT.name, render_groups(
        "/ip dns static",
        [
            (f"add name=$value type=FWD forward-to=Yandex address-list=to_isp match-subdomain={'yes' if match else 'no'} comment={managed_comment(comment_prefix, code)}", name)
            for name, match, code in rows
        ],
    )), encoding="utf-8")
    print(f"Generated {len(collected)} categories -> {SITE_OUTPUT}")
    print(f"Generated {len(rows)} domains -> {DOMAINS_OUTPUT}")


def fetch_geofeed(name, country, url, ripe_networks):
    """Return public IPv4 prefixes for the configured country absent from RIPE."""
    by_first = {}
    for network in set(ripe_networks):
        by_first.setdefault(int(network.network_address) >> 24, []).append(network)
    for networks in by_first.values():
        networks.sort()
    prefixes = []
    for raw in fetch_bytes(url).decode("utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [field.strip() for field in line.split(",")]
        if len(fields) < 2 or fields[1].upper() != country or ":" in fields[0]:
            continue
        prefix = validate_prefix(fields[0])
        if prefix is None:
            continue
        network = ipaddress.IPv4Network(prefix)
        covered = False
        for ripe_network in by_first.get(int(network.network_address) >> 24, []):
            if ripe_network.prefixlen > network.prefixlen:
                break
            if network.subnet_of(ripe_network):
                covered = True
                break
        if not covered:
            prefixes.append(prefix)
    if not prefixes:
        raise RuntimeError(f"geofeed {name} contains no {country} IPv4 prefixes")
    return prefixes


def generate_ripe(comment_prefix, ripe_sources, geofeeds, custom_prefixes):
    country, url = ripe_sources[0]
    prefixes = fetch_prefixes(url)
    ripe_networks = [ipaddress.IPv4Network(prefix) for prefix in prefixes]
    prefixes.sort(key=lambda prefix: ipaddress.IPv4Network(prefix))
    supplemental = []
    for name, feed_country, feed_url in geofeeds:
        supplemental.extend(
            (ipaddress.IPv4Network(prefix), f"GEOFEED-{name.upper()}-{feed_country}")
            for prefix in fetch_geofeed(name, feed_country, feed_url, ripe_networks)
        )
    supplemental.extend(
        (ipaddress.IPv4Network(prefix), comment)
        for prefix, comment in custom_prefixes
    )
    custom = sorted(set(supplemental), key=lambda item: item[0])
    ripe_comment = managed_comment(comment_prefix, f"RIPE-{country}")
    entries = [(f"add address=$value list={country} comment={ripe_comment}", prefix) for prefix in prefixes]
    entries.extend((f"add address=$value list={country} comment={managed_comment(comment_prefix, comment)}", str(network)) for network, comment in custom)
    Path(OUTPUT).write_text(wrap_anchor(Path(OUTPUT).name, render_groups("/ip firewall address-list", entries)), encoding="utf-8")
    timeout_entries = [(f"add address=$value list={country} comment={ripe_comment} timeout=2592000", prefix) for prefix in prefixes]
    timeout_entries.extend(
        (f"add address=$value list={country} comment={managed_comment(comment_prefix, comment)} timeout=2592000", str(network))
        for network, comment in custom
    )
    Path(OUTPUT_TIMEOUT).write_text(
        wrap_anchor(Path(OUTPUT_TIMEOUT).name, render_groups("/ip firewall address-list", timeout_entries)),
        encoding="utf-8",
    )
    print(f"Generated {len(prefixes)} prefixes -> {OUTPUT}, {OUTPUT_TIMEOUT}")


def release_version(value=None):
    """Return the release date. The date is also the GitHub tag and URL path."""
    if value is None:
        value = time.strftime("%Y%m%d", time.gmtime())
    if not RELEASE_RE.fullmatch(value):
        raise ValueError(f"invalid release date: {value}")
    return value


def split_records(path, keep_anchor=False):
    text = Path(path).read_text(encoding="utf-8")
    if text and not text.endswith("\n"):
        raise RuntimeError(f"{path} has no trailing newline")
    rows = text.splitlines()
    if keep_anchor:
        return rows
    if rows and rows[0].startswith("# ru-ranges-begin "):
        name = Path(path).name
        begin = rows[0].split(" ")
        end = rows[-1].split(" ")
        if len(begin) != 4 or len(end) != 4 or begin[1:] != ["ru-ranges-begin", name, begin[3]] or end[1:] != ["ru-ranges-end", name, begin[3]] or int(begin[3]) != len(rows) - 2:
            raise RuntimeError(f"{path} anchor does not cover the complete file")
        rows = rows[1:-1]
    if any(not row or row != row.strip() for row in rows):
        raise RuntimeError(f"{path} contains a blank or padded record")
    return rows


def snapshot_anchor(ranges_path, domains_path):
    ranges = split_records(ranges_path, keep_anchor=True)
    domains = split_records(domains_path, keep_anchor=True)
    if not ranges or not domains:
        raise RuntimeError("empty snapshot")
    digest = hashlib.sha256()
    for row in ranges:
        digest.update(row.encode())
        digest.update(b"\n")
    return ranges[0], ranges[-1], len(ranges), domains[0], len(domains), digest.hexdigest()


def write_manifest(path, chain):
    lines = ["version\tparent\tranges\tdomains\tsha256"]
    previous = "-"
    for version, anchor in chain:
        first, last, range_count, domain_first, domain_count, digest = anchor
        lines.append("\t".join((
            version, previous, str(range_count), str(domain_count), digest,
            first, last, domain_first,
        )))
        previous = version
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def read_manifest(path):
    rows = split_records(path)
    if not rows or rows[0] != "version\tparent\tranges\tdomains\tsha256":
        raise RuntimeError(f"{path} has an invalid manifest header")
    chain = []
    previous = "-"
    for row in rows[1:]:
        version, parent, range_count, domain_count, digest, first, last, domain_first = row.split("\t")
        if not RELEASE_RE.fullmatch(version) or parent != previous:
            raise RuntimeError(f"{path} breaks the release chain at {version}")
        chain.append((version, (first, last, int(range_count), domain_first, int(domain_count), digest)))
        previous = version
    return chain


def render_groups(path, entries):
    """Write one RouterOS path and loop over values sharing the same action."""
    grouped = {}
    order = []
    for action, value in entries:
        if action not in grouped:
            grouped[action] = []
            order.append(action)
        grouped[action].append(value)
    lines = [path]
    for action in order:
        lines.append(":foreach value in={")
        lines.extend(f"\"{value}\"" for value in grouped[action])
        lines.append(f"}} do={{ {action} }}")
    return "\n".join(lines) + "\n"


def wrap_anchor(name, body):
    """Put matching comments around a file so a partial download is detectable."""
    count = len(body.splitlines())
    return f"# ru-ranges-begin {name} {count}\n{body}# ru-ranges-end {name} {count}\n"


def delta_commands(old_rows, new_rows, remove, add):
    old = set(old_rows)
    new = set(new_rows)
    removed = [row for row in old_rows if row not in new]
    added = [row for row in new_rows if row not in old]
    return [remove(row) for row in removed] + [add(row) for row in added], len(added), len(removed)


def record_values(rows):
    """Return values from one compact RouterOS group, ignoring the file wrapper."""
    values = []
    current = None
    for row in rows:
        if row.startswith(":foreach value in={"):
            current = []
            continue
        if row.startswith("} do={") and current is not None:
            action = row.removeprefix("} do={ ").removesuffix(" }")
            marker = "address=$value" if "address=$value" in action else "name=$value"
            values.extend(
                action.replace(marker, value.strip(chr(34)), 1)
                for value in current
            )
            current = None
            continue
        if current is not None:
            current.append(row)
            continue
        if " address=" in f" {row}" or " name=" in f" {row}":
            values.append(row)
    return [normalize_record(value) for value in values]


def normalize_record(row):
    """Compare records by their fields, ignoring command order and the path prefix."""
    fields = row.replace("/ip firewall address-list ", "").replace("/ip dns static ", "")
    parts = fields.split()
    return " ".join(sorted(part for part in parts if "=" in part))


def address_delta(old_rows, new_rows):
    def fields(row):
        return dict(part.split("=", 1) for part in row.split() if "=" in part)

    def remove(row):
        item = fields(row)
        return ("remove [find where list=RU address=$value comment=%s]" % item["comment"], item["address"])

    def add(row):
        item = fields(row)
        return ("add address=$value list=RU comment=%s" % item["comment"], item["address"])

    return delta_commands(record_values(old_rows), record_values(new_rows), remove, add)


def domain_delta(old_rows, new_rows):
    def remove(row):
        fields = dict(part.split("=", 1) for part in row.split() if "=" in part)
        return ("remove [find where name=$value comment=%s]" % fields["comment"], fields["name"])

    def add(row):
        fields = dict(part.split("=", 1) for part in row.split() if "=" in part)
        return ("add name=$value type=FWD forward-to=Yandex address-list=to_isp match-subdomain=no comment=%s" % fields["comment"], fields["name"])

    return delta_commands(record_values(old_rows), record_values(new_rows), remove, add)


def write_delta(path, old_ranges, new_ranges, old_domains, new_domains):
    addresses, added_ranges, removed_ranges = address_delta(old_ranges, new_ranges)
    domains, added_domains, removed_domains = domain_delta(old_domains, new_domains)
    address_entries = addresses
    domain_entries = domains
    body = ""
    if address_entries:
        body += render_groups("/ip firewall address-list", address_entries)
    if domain_entries:
        body += render_groups("/ip dns static", domain_entries)
    path.write_text(wrap_anchor(path.name, body) if body else "", encoding="utf-8")
    return {
        "ranges_add": added_ranges,
        "ranges_remove": removed_ranges,
        "domains_add": added_domains,
        "domains_remove": removed_domains,
    }


def load_release(path, keep_anchor=False):
    directory = Path(path)
    ranges = split_records(directory / FULL_NAMES["ranges"], keep_anchor)
    domains = split_records(directory / FULL_NAMES["domains"], keep_anchor)
    anchor = snapshot_anchor(directory / FULL_NAMES["ranges"], directory / FULL_NAMES["domains"])
    return ranges, domains, anchor


def source_snapshot(source):
    """Read one candidate snapshot without creating a release directory."""
    source = Path(source)
    generated = {
        "ranges": source / OUTPUT,
        "domains": source / DOMAINS_OUTPUT,
        "site": source / SITE_OUTPUT,
        "timeout": source / OUTPUT_TIMEOUT,
    }
    ranges = split_records(generated["ranges"], keep_anchor=True)
    domains = split_records(generated["domains"], keep_anchor=True)
    site = generated["site"].read_bytes()
    timeout = generated["timeout"].read_bytes()
    if not site or not timeout:
        raise RuntimeError("empty source file")
    anchor = snapshot_anchor(generated["ranges"], generated["domains"])
    return ranges, domains, site, timeout, anchor


def build_release(ranges, domains, site, timeout, destination, previous=None):
    """Write one changed full snapshot and, when previous exists, one non-empty delta."""
    destination = Path(destination)
    if not RELEASE_RE.fullmatch(destination.name):
        raise ValueError(f"invalid release directory: {destination.name}")
    destination.mkdir(parents=True, exist_ok=False)
    (destination / FULL_NAMES["ranges"]).write_text("\n".join(ranges) + "\n", encoding="utf-8")
    (destination / FULL_NAMES["domains"]).write_text("\n".join(domains) + "\n", encoding="utf-8")
    (destination / FULL_NAMES["site"]).write_bytes(site)
    (destination / FULL_NAMES["timeout"]).write_bytes(timeout)
    anchor = snapshot_anchor(destination / FULL_NAMES["ranges"], destination / FULL_NAMES["domains"])
    counts = {"ranges_add": len(ranges), "ranges_remove": 0, "domains_add": len(domains), "domains_remove": 0}
    if previous is not None:
        old_ranges, old_domains, _old_anchor = load_release(previous)
        counts = write_delta(destination / "delta.rsc", old_ranges, ranges, old_domains, domains)
        if sum(counts.values()) == 0:
            raise RuntimeError("unchanged snapshot must not create a delta")
    return anchor, counts


def publish_local(version=None, source=Path("."), releases=RELEASES):
    """Create a release only when the snapshot differs from the latest full release."""
    releases = Path(releases)
    releases.mkdir(parents=True, exist_ok=True)
    manifest_path = releases / "manifest.tsv"
    chain = read_manifest(manifest_path) if manifest_path.exists() else []
    previous = releases / chain[-1][0] if chain else None
    ranges, domains, site, timeout, anchor = source_snapshot(source)
    if previous is not None:
        old_ranges, old_domains, old_anchor = load_release(previous)
        old_site = (previous / FULL_NAMES["site"]).read_bytes()
        old_timeout = (previous / FULL_NAMES["timeout"]).read_bytes()
        unchanged = (
            old_ranges == ranges and old_domains == domains and old_site == site
            and old_timeout == timeout and old_anchor == anchor
        )
        if unchanged:
            if (releases / "latest").read_text(encoding="utf-8").strip() != previous.name:
                raise RuntimeError("latest does not point to the unchanged release")
            print(f"No changes: latest remains {previous.name}")
            return None
    version = release_version(version)
    if previous is not None and version <= previous.name:
        raise RuntimeError(f"release {version} does not follow downloaded release {previous.name}")
    anchor, counts = build_release(ranges, domains, site, timeout, releases / version, previous)
    chain.append((version, anchor))
    temporary = releases / "manifest.tsv.tmp"
    write_manifest(temporary, chain)
    temporary.replace(manifest_path)
    (releases / "latest").write_text(version + "\n", encoding="utf-8")
    checked = verify_releases(releases)
    if checked[-1] != version:
        raise RuntimeError("latest release was not verified")
    print(
        f"Release {version}: ranges +{counts['ranges_add']}/-{counts['ranges_remove']}, "
        f"domains +{counts['domains_add']}/-{counts['domains_remove']}"
    )
    return version


def verify_releases(releases=RELEASES):
    """Check anchors, the real version chain, and that each delta reaches the next snapshot."""
    releases = Path(releases)
    chain = read_manifest(releases / "manifest.tsv")
    if not chain:
        raise RuntimeError("manifest contains no releases")
    latest = (releases / "latest").read_text(encoding="utf-8").strip()
    if latest != chain[-1][0]:
        raise RuntimeError(f"latest points to {latest}, manifest ends at {chain[-1][0]}")
    directories = sorted(path.name for path in releases.iterdir() if path.is_dir())
    if directories != [version for version, _anchor in chain]:
        raise RuntimeError("release directories do not match the manifest chain")
    previous_ranges = previous_domains = None
    for version, expected in chain:
        directory = releases / version
        for name in FULL_NAMES.values():
            if (directory / name).stat().st_size <= 0:
                raise RuntimeError(f"{version}/{name} is empty")
        ranges, domains, anchor = load_release(directory)
        if anchor != expected:
            raise RuntimeError(f"{version} anchor does not match the manifest")
        delta_path = directory / "delta.rsc"
        if previous_ranges is None:
            if delta_path.exists():
                raise RuntimeError("first release must not contain a delta")
        else:
            expected_delta, _added, _removed = address_delta(previous_ranges, ranges)
            domain_part, _added_domains, _removed_domains = domain_delta(previous_domains, domains)
            expected_delta.extend(domain_part)
            if not delta_path.is_file() or delta_path.stat().st_size <= 0:
                raise RuntimeError(f"{version} delta must contain changes")
            actual = record_values(split_records(delta_path))
            expected_values = [action.replace("$value", "").replace("  ", " ") for action, value in expected_delta]
            if actual != expected_values or not actual:
                raise RuntimeError(f"{version} delta does not reproduce its snapshot")
        previous_ranges, previous_domains = ranges, domains
    return [version for version, _anchor in chain]


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode not in {"all", "ripe", "site", "release", "verify"}:
        raise SystemExit("usage: python generate.py [all|ripe|site|release|verify]")
    if mode == "verify":
        print("Verified " + " ".join(verify_releases()))
        return
    if mode == "release":
        source = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(".")
        created = publish_local(sys.argv[2] if len(sys.argv) > 2 else None, source)
        if created is None:
            raise SystemExit(0)
        return
    comment_prefix, ripe_sources, geofeeds, custom_prefixes, geosites, categories, priorities, custom_domains, custom_exact, suffixes, keep_full = load_settings(SETTINGS)
    if mode in {"all", "ripe"}:
        generate_ripe(comment_prefix, ripe_sources, geofeeds, custom_prefixes)
    if mode in {"all", "site"}:
        write_site_outputs(build_site(geosites, categories, custom_domains, custom_exact, suffixes, keep_full), comment_prefix, priorities)


def registered_domain(name, suffixes, keep_full):
    labels = domain_labels(name)
    matched = ()
    for size in range(2, len(labels)):
        tail = labels[-size:]
        if tail in suffixes and len(tail) > len(matched):
            matched = tail
    if matched and any(part in keep_full for part in matched):
        return name
    keep = len(matched) + 1 if matched else 2
    return name if len(labels) <= keep else ".".join(labels[-keep:])
if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(error, file=sys.stderr)
        sys.exit(1)


