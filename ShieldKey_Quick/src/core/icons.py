import hashlib
import os
import re
import shutil
import sys
import urllib.parse
import urllib.request
from PySide6.QtCore import QThread, Signal

from core.storage import DATA_DIR

ICONS_CACHE_DIR = os.path.join(DATA_DIR, "icons_cache")


def _bundled_icons_dir() -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, "icons_cache")
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "icons_cache")


def seed_offline_icons() -> None:
    """Copy bundled offline icons into %APPDATA%\\ShieldKey_Quick\\icons_cache on first run."""
    os.makedirs(ICONS_CACHE_DIR, exist_ok=True)
    src = _bundled_icons_dir()
    if os.path.isdir(src) and os.path.abspath(src) != os.path.abspath(ICONS_CACHE_DIR):
        for fname in os.listdir(src):
            dst = os.path.join(ICONS_CACHE_DIR, fname)
            if not os.path.exists(dst):
                try:
                    shutil.copy2(os.path.join(src, fname), dst)
                except Exception:
                    pass


seed_offline_icons()

# Built-in mapping of popular services -> (domain, brand_hex_color)
KNOWN_SERVICES: dict[str, tuple[str, str]] = {
    "github": ("github.com", "#24292e"),
    "google": ("google.com", "#4285f4"),
    "gmail": ("mail.google.com", "#ea4335"),
    "microsoft": ("microsoft.com", "#00a4ef"),
    "outlook": ("outlook.com", "#0078d4"),
    "office": ("office.com", "#d83b01"),
    "azure": ("azure.microsoft.com", "#0089d6"),
    "apple": ("apple.com", "#a2aaad"),
    "icloud": ("icloud.com", "#3693f3"),
    "discord": ("discord.com", "#5865f2"),
    "telegram": ("telegram.org", "#26a5e4"),
    "steam": ("steampowered.com", "#1b2838"),
    "binance": ("binance.com", "#f0b90b"),
    "bybit": ("bybit.com", "#f7a600"),
    "okx": ("okx.com", "#ffffff"),
    "coinbase": ("coinbase.com", "#0052ff"),
    "kraken": ("kraken.com", "#5741d9"),
    "aws": ("aws.amazon.com", "#ff9900"),
    "amazon": ("amazon.com", "#ff9900"),
    "cloudflare": ("cloudflare.com", "#f38020"),
    "gitlab": ("gitlab.com", "#fc6d26"),
    "bitbucket": ("bitbucket.org", "#0052cc"),
    "notion": ("notion.so", "#ffffff"),
    "figma": ("figma.com", "#a259ff"),
    "slack": ("slack.com", "#4a154b"),
    "zoom": ("zoom.us", "#2d8cff"),
    "paypal": ("paypal.com", "#003087"),
    "stripe": ("stripe.com", "#635bff"),
    "facebook": ("facebook.com", "#1877f2"),
    "meta": ("meta.com", "#0668e1"),
    "instagram": ("instagram.com", "#e4405f"),
    "twitter": ("x.com", "#ffffff"),
    "reddit": ("reddit.com", "#ff4500"),
    "twitch": ("twitch.tv", "#9146ff"),
    "epic": ("epicgames.com", "#313131"),
    "ubisoft": ("ubisoft.com", "#0070ff"),
    "riot": ("riotgames.com", "#d32936"),
    "proton": ("proton.me", "#6d4aff"),
    "bitwarden": ("bitwarden.com", "#175ddc"),
    "1password": ("1password.com", "#0094f5"),
    "opnsense": ("opnsense.org", "#d94f00"),
    "pfsense": ("pfsense.org", "#212121"),
    "mikrotik": ("mikrotik.com", "#293239"),
    "proxmox": ("proxmox.com", "#e57000"),
    "synology": ("synology.com", "#b6b6b6"),
    "ubiquiti": ("ui.com", "#0559c9"),
    "unifi": ("ui.com", "#0559c9"),
    "hetzner": ("hetzner.com", "#d50c2d"),
    "digitalocean": ("digitalocean.com", "#0080ff"),
    "vercel": ("vercel.com", "#ffffff"),
    "netlify": ("netlify.com", "#00c7b7"),
    "openai": ("openai.com", "#10a37f"),
    "chatgpt": ("chatgpt.com", "#10a37f"),
    "anthropic": ("anthropic.com", "#d97757"),
    "claude": ("claude.ai", "#d97757"),
    "linkedin": ("linkedin.com", "#0a66c2"),
    "dropbox": ("dropbox.com", "#0061ff"),
    "adobe": ("adobe.com", "#ff0000"),
    "jira": ("atlassian.com", "#0052cc"),
    "atlassian": ("atlassian.com", "#0052cc"),
    "trello": ("trello.com", "#0079bf"),
    "spotify": ("spotify.com", "#1db954"),
    "netflix": ("netflix.com", "#e50914"),
    "privat24": ("privat24.ua", "#5cb85c"),
    "monobank": ("monobank.ua", "#000000"),
    "diia": ("diia.gov.ua", "#ffffff"),
    "rozetka": ("rozetka.com.ua", "#00a046"),
    "docker": ("docker.com", "#2496ed"),
    "npm": ("npmjs.com", "#cb3837"),
    "pypi": ("pypi.org", "#3775a9"),
    "tailscale": ("tailscale.com", "#4b7bec"),
    "wireguard": ("wireguard.com", "#88171a"),
    "openvpn": ("openvpn.net", "#ea7e20"),
    "nextcloud": ("nextcloud.com", "#0082c9"),
    "wordpress": ("wordpress.org", "#21759b"),
    "shopify": ("shopify.com", "#96bf48"),
    "ebay": ("ebay.com", "#e53238"),
    "aliexpress": ("aliexpress.com", "#ff4747"),
}


def ensure_cache_dir() -> None:
    os.makedirs(ICONS_CACHE_DIR, exist_ok=True)


def resolve_domain(query: str) -> str | None:
    """Resolve a service name or URL into a probable domain name."""
    q = query.strip()
    if not q:
        return None

    # Full URL
    if "://" in q:
        host = urllib.parse.urlparse(q).netloc.split(":")[0].strip().lower()
        return host or None

    low = q.lower()
    # Direct domain-like string (e.g. "i-delta.istar.org.ua")
    if "." in low and " " not in low and re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", low):
        return low

    # Match against built-in popular services
    for key, (domain, _) in KNOWN_SERVICES.items():
        if key in low:
            return domain

    # Fallback: clean first word -> <word>.com
    words = re.findall(r"[a-z0-9]+", low)
    if words and len(words[0]) >= 2:
        return f"{words[0]}.com"
    return None


def cache_path_for(domain: str) -> str:
    ensure_cache_dir()
    safe = re.sub(r"[^a-z0-9.-]", "_", domain.lower())
    if len(safe) > 48:
        safe = hashlib.md5(domain.encode("utf-8")).hexdigest()
    return os.path.join(ICONS_CACHE_DIR, f"{safe}.png")


def get_cached_icon(query: str) -> str | None:
    domain = resolve_domain(query)
    if not domain:
        return None
    path = cache_path_for(domain)
    return path if os.path.isfile(path) else None


def fetch_icon_online(query: str, timeout: float = 4.0) -> str | None:
    """Download high-res favicon from Google Favicon API and cache locally."""
    domain = resolve_domain(query)
    if not domain:
        return None
    path = cache_path_for(domain)
    if os.path.isfile(path):
        return path

    url = f"https://www.google.com/s2/favicons?domain={urllib.parse.quote(domain)}&sz=128"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(524_288)
        # Ignore tiny/empty fallback responses
        if not data or len(data) < 250:
            return None
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        return path
    except Exception:
        return None


def _download_bytes(url: str, timeout: float = 3.5) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(524_288)
        if not data or len(data) < 250:
            return None
        return data
    except Exception:
        return None


def search_icons_multi(query: str, max_results: int = 6) -> list[tuple[str, str]]:
    """Return multiple unique icon candidates [(label, local_path), ...] from offline cache + online sources."""
    ensure_cache_dir()
    q = query.strip()
    if not q:
        return []

    results: list[tuple[str, str]] = []
    seen_hashes: set[str] = set()

    def add_file(label: str, path: str) -> None:
        if not os.path.isfile(path):
            return
        try:
            with open(path, "rb") as f:
                h = hashlib.md5(f.read()).hexdigest()
        except Exception:
            return
        if h not in seen_hashes:
            seen_hashes.add(h)
            results.append((label, path))

    # 1. Offline cache matches first
    low = q.lower()
    words = re.findall(r"[a-z0-9]+", low)
    if os.path.isdir(ICONS_CACHE_DIR):
        for fname in sorted(os.listdir(ICONS_CACHE_DIR)):
            if not fname.lower().endswith((".png", ".ico")):
                continue
            fl = fname.lower()
            if any(w in fl for w in words if len(w) >= 2):
                add_file(fname.rsplit(".", 1)[0], os.path.join(ICONS_CACHE_DIR, fname))
                if len(results) >= max_results:
                    return results

    # 2. Build candidate domains
    domains: list[str] = []
    primary = resolve_domain(q)
    if primary:
        domains.append(primary)
    if words and "." not in low:
        base = words[0]
        for tld in ("com", "org", "io", "net", "ua", "app"):
            d = f"{base}.{tld}"
            if d not in domains:
                domains.append(d)

    # 3. Fetch from Google Favicon API + DuckDuckGo Icons
    for dom in domains[:5]:
        if len(results) >= max_results:
            break
        # Google 128px PNG
        g_path = cache_path_for(dom)
        if not os.path.isfile(g_path):
            data = _download_bytes(f"https://www.google.com/s2/favicons?domain={urllib.parse.quote(dom)}&sz=128")
            if data:
                with open(g_path, "wb") as f:
                    f.write(data)
        add_file(dom, g_path)

        if len(results) >= max_results:
            break
        # DuckDuckGo ICO variant
        ddg_path = cache_path_for(f"ddg_{dom}")
        if not os.path.isfile(ddg_path):
            data = _download_bytes(f"https://icons.duckduckgo.com/ip3/{urllib.parse.quote(dom)}.ico")
            if data:
                with open(ddg_path, "wb") as f:
                    f.write(data)
        add_file(f"{dom} (alt)", ddg_path)

    return results[:max_results]


class IconFetchWorker(QThread):
    finished_icon = Signal(str, str)  # query, icon_path (empty if failed)

    def __init__(self, query: str, parent=None) -> None:
        super().__init__(parent)
        self.query = query

    def run(self) -> None:
        path = fetch_icon_online(self.query)
        self.finished_icon.emit(self.query, path or "")


class IconSearchWorker(QThread):
    finished_results = Signal(str, list)  # query, [(label, path), ...]

    def __init__(self, query: str, parent=None) -> None:
        super().__init__(parent)
        self.query = query

    def run(self) -> None:
        items = search_icons_multi(self.query, max_results=6)
        self.finished_results.emit(self.query, items)
