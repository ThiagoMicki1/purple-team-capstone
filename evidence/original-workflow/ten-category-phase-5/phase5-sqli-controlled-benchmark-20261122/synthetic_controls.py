import hashlib
import re
import unicodedata

BASES = {
    "train": {
        "product_search": ["blue linen tote", "trail running shoes", "ceramic coffee mug", "wireless desk lamp", "garden hand tools", "canvas travel pouch", "bamboo serving board", "waterproof hiking jacket", "leather notebook cover", "compact bike pump"],
        "apostrophe": ["O'Brien cookbook", "D'Arcy camera bag", "L'Atelier candle", "traveler's journal", "children's science kit", "chef's apron", "St. John's map", "artist's sketchbook", "captain's logbook", "customers' guide"],
        "unicode": ["café table", "crème brûlée torch", "東京 travel guide", "München bicycle bell", "jalapeño seeds", "naïve art print", "São Paulo atlas", "façade repair book", "über lightweight pack", "Ångström lab notebook"],
        "technical": ["SQL query planner guide", "C++ reference manual", "PostgreSQL backup notes", "HTTP URI encoding examples", "Unicode normalization reference", "JavaScript string guide", "database migration checklist", "JSON schema tutorial", "RFC 3986 overview", "Python regular expression manual"],
        "long": ["field-tested canvas daypack", "recycled glass water bottle", "stainless steel tea infuser", "lightweight camping blanket", "adjustable reading lamp", "wooden kitchen timer", "weatherproof garden gloves", "portable audio recorder", "folding bicycle helmet", "insulated lunch container"],
    },
    "calibration": {
        "product_search": ["red wool scarf", "portable tea infuser", "maple cutting board", "reusable shopping basket", "ceramic plant pot", "folding camp chair", "linen table runner", "blue enamel kettle", "bike repair stand", "soft cotton bath towel"],
        "apostrophe": ["Nora's album case", "O'Connell travel mug", "L'Herbier garden book", "isn't a problem guide", "Miller's recipe cards", "authors' quote collection", "D'Angelo desk clock", "travellers' phrasebook", "James' repair kit", "company's history book"],
        "unicode": ["piñata party supplies", "café crème cup", "東京 stationery", "Zürich walking map", "niño's picture book", "façade design cards", "Łódź city guide", "smörgås recipe book", "Montréal cycling map", "naïve painting album"],
        "technical": ["SQL transaction guide", "C++ template examples", "PostgreSQL query planner", "HTTP header reference", "Unicode code point chart", "JavaScript modules guide", "database index manual", "JSON parser tutorial", "RFC 3986 reference", "Python typing examples"],
        "long": ["soft merino travel blanket", "compact stainless lunch box", "rechargeable reading light", "handmade ceramic serving bowl", "weatherproof hiking compass", "recycled cotton storage bag", "portable digital kitchen scale", "adjustable garden hose nozzle", "folding music stand", "bamboo desk organizer"],
    },
}
VARIANTS = {"train": ["catalog", "price", "reviews", "details"], "calibration": ["catalog", "size"]}

def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def canon(value):
    value = unicodedata.normalize("NFKC", value or "").casefold().strip()
    return re.sub(r"\s+", " ", value)

def template(value):
    value = canon(value)
    value = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", "<uuid>", value)
    value = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", value)
    value = re.sub(r"\b\d+\b", "<n>", value)
    return re.sub(r"\s+", " ", value)

def js_cap(value):
    return value.encode("utf-16-le", errors="surrogatepass")[:400].decode("utf-16-le", errors="ignore")

def bounded(value):
    return value.encode("utf-8", errors="replace")[:2048].decode("utf-8", errors="ignore")

def generate(split):
    source_split = "train" if split == "development" else split
    if source_split not in BASES or split not in ("development", "calibration"):
        raise ValueError("Only development and calibration synthetic controls are defined")
    rows = []
    variants = VARIANTS[source_split]
    for family, bases in BASES[source_split].items():
        for index, base in enumerate(bases):
            group = f"synthetic-{split}-{family}-{index:02d}"
            for variant in variants:
                if family == "long":
                    value = f"{base} {variant} search for everyday use. Compare available sizes, colors, material, care instructions, dimensions, warranty, shipping options, and customer reviews before choosing this item for home or travel."
                else:
                    value = f"{base} {variant}"
                value = bounded(js_cap(value))
                rows.append({"value": value, "family": family, "group": group,
                             "group_hash": sha(group), "value_hash": sha(canon(value)),
                             "template_hash": sha(template(value)), "split": split})
    return rows

