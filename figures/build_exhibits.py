"""Build the assessment exhibits. Output is original artwork from the lab session results."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FIG = ROOT / "figures"
EVIDENCE = ROOT / "evidence"

BG = (14, 17, 22)
CARD = (22, 27, 34)
CARD_ALT = (28, 33, 40)
LINE = (48, 54, 61)
TEXT = (230, 237, 243)
MUTED = (139, 148, 158)
AMBER = (210, 153, 34)
RED = (248, 81, 73)
GREEN = (63, 185, 80)
BLUE = (88, 166, 255)
WHITE = (255, 255, 255)


def font(size, bold=False):
    name = "segoeuib.ttf" if bold else "segoeui.ttf"
    path = Path(r"C:\Windows\Fonts") / name
    if not path.exists():
        path = Path(r"C:\Windows\Fonts") / ("arialbd.ttf" if bold else "arial.ttf")
    return ImageFont.truetype(str(path), size)


def mono(size):
    path = Path(r"C:\Windows\Fonts\consola.ttf")
    if not path.exists():
        path = Path(r"C:\Windows\Fonts\cour.ttf")
    return ImageFont.truetype(str(path), size)


def wrap(draw, text, fnt, width):
    words = text.split()
    lines, cur = [], ""
    for word in words:
        trial = word if not cur else f"{cur} {word}"
        if draw.textlength(trial, font=fnt) <= width:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines


def rounded(draw, box, radius, fill, outline=None, width=1):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def new(w, h):
    img = Image.new("RGB", (w, h), BG)
    return img, ImageDraw.Draw(img)


def save(img, name):
    path = FIG / name
    img.save(path, "PNG", optimize=True)
    print(path, img.size)


def exposure_path():
    w, h = 1400, 430
    img, d = new(w, h)
    d.text((48, 36), "Exposure path", font=font(28, True), fill=TEXT)
    d.text(
        (48, 78),
        "One world-readable prefix was enough to reach a second IAM user and a cardholder object.",
        font=font(16),
        fill=MUTED,
    )

    steps = [
        ("1", "Public site", "The page source names\nthe bucket that stores\nstatic assets."),
        ("2", "shared/", "Anonymous read of a\nmigration archive left\nin that prefix."),
        ("3", "pam-test", "Long-lived access keys\nfor this IAM user sit\nin the migration script."),
        ("4", "Credential export", "The export holds it-admin\nplus passwords for the\nother services."),
        ("5", "admin/", "it-admin reads the\ncardholder file, including\nPAN and CVV."),
    ]
    box_w, box_h = 220, 196
    gap = 28
    total = len(steps) * box_w + (len(steps) - 1) * gap
    x0 = (w - total) // 2
    y0 = 150
    title_f = font(18, True)
    body_f = font(15)
    num_f = font(14, True)

    for i, (num, title, body) in enumerate(steps):
        x = x0 + i * (box_w + gap)
        outline = RED if i == 4 else AMBER
        rounded(d, (x, y0, x + box_w, y0 + box_h), 14, CARD, outline, 2)
        d.ellipse((x + 16, y0 + 16, x + 40, y0 + 40), fill=outline)
        tw = d.textlength(num, font=num_f)
        d.text((x + 28 - tw / 2, y0 + 20), num, font=num_f, fill=BG)
        d.text((x + 52, y0 + 18), title, font=title_f, fill=TEXT)
        yy = y0 + 64
        for line in body.split("\n"):
            d.text((x + 18, yy), line, font=body_f, fill=MUTED)
            yy += 24
        if i < len(steps) - 1:
            ax = x + box_w + 4
            ay = y0 + box_h // 2
            d.line((ax, ay, ax + gap - 8, ay), fill=LINE, width=2)
            d.polygon(
                [(ax + gap - 8, ay - 5), (ax + gap - 2, ay), (ax + gap - 8, ay + 5)],
                fill=MUTED,
            )

    d.text(
        (48, 390),
        "Lab account 794929857501   ·   us-east-1   ·   bucket dev.huge-logistics.com",
        font=font(14),
        fill=MUTED,
    )
    save(img, "exposure-path.png")


def access_results():
    w, h = 1400, 620
    img, d = new(w, h)
    d.text((48, 32), "Who could list, and who could read", font=font(28, True), fill=TEXT)
    d.text(
        (48, 74),
        "Results from the lab session. Anonymous calls were unsigned. The other two rows are IAM users.",
        font=font(16),
        fill=MUTED,
    )

    headers = ["Principal", "Root list", "index.html", "static/", "shared/", "migration-files/", "admin/"]
    rows = [
        ["Anonymous", "Conditional", "Read", "List + read", "List + read", "Denied", "Denied"],
        ["pam-test", "List", "Read", "List + read", "List + read", "List + read", "List only"],
        ["it-admin", "List", "Read", "List + read", "List + read", "List + read", "List + read"],
    ]
    widths = [190, 160, 150, 170, 170, 230, 170]
    x0, y0 = 48, 130
    rh, hh = 78, 52
    table_w = sum(widths)

    def cell_color(value, col_name):
        if value in ("Denied",):
            return GREEN
        if col_name == "admin/" and value == "List + read":
            return RED
        if value in ("List + read", "List only", "Conditional"):
            return AMBER
        if value == "Read":
            return BLUE
        return TEXT

    # header
    x = x0
    for i, (header, cw) in enumerate(zip(headers, widths)):
        rounded(d, (x, y0, x + cw - 8, y0 + hh), 8, CARD_ALT, LINE, 1)
        d.text((x + 14, y0 + 16), header, font=font(15, True), fill=MUTED)
        x += cw

    body = font(16, True)
    for r, row in enumerate(rows):
        x = x0
        y = y0 + hh + 10 + r * (rh + 8)
        for c, (value, cw) in enumerate(zip(row, widths)):
            rounded(d, (x, y, x + cw - 8, y + rh), 8, CARD, LINE, 1)
            fill = TEXT if c == 0 else cell_color(value, headers[c])
            d.text((x + 14, y + 28), value, font=body, fill=fill)
            x += cw

    notes = [
        "Conditional: the anonymous root list succeeds when the request supplies delimiter / and an empty prefix. A recursive list omits that delimiter and is denied, including under static/.",
        "List only: pam-test can inventory admin/ and cannot download it. ExplicitDenyAdminAccess denies that user s3:Get* on admin/*. it-admin has no such deny, and the cardholder object was readable.",
        "AllowAllExceptAdmin grants both IAM users s3:Get* and s3:List* on the whole bucket. The name describes a restriction that lives only in the separate deny.",
    ]
    y = y0 + hh + 10 + 3 * (rh + 8) + 16
    note_f = font(15)
    for note in notes:
        lines = wrap(d, note, note_f, table_w - 8)
        for line in lines:
            d.text((48, y), line, font=note_f, fill=MUTED)
            y += 22
        y += 8
    save(img, "access-results.png")


def logging_gap():
    w, h = 1400, 560
    img, d = new(w, h)
    d.text((48, 32), "What a default CloudTrail trail records", font=font(28, True), fill=TEXT)
    d.text(
        (48, 74),
        "Object reads are data events. They are absent from a management-only trail for every principal, including IAM users.",
        font=font(16),
        fill=MUTED,
    )

    cards = [
        (
            GREEN,
            "Present in a default management trail",
            [
                "sts:GetCallerIdentity for pam-test and it-admin",
                "s3:GetBucketPolicy from the session",
                "Other management calls made with those keys",
            ],
            "This shows that the keys were used. It does not show which objects were read.",
        ),
        (
            RED,
            "Absent unless S3 data events are enabled",
            [
                "Unsigned ListObjects of the bucket and of shared/",
                "GetObject of the migration archive",
                "GetObject of the credential export",
                "GetObject of the cardholder file by it-admin",
            ],
            "A quiet trail is not evidence that the files stayed unread.",
        ),
    ]
    gap = 24
    cw = (w - 96 - gap) // 2
    y0 = 130
    ch = 360
    body = font(16)
    title_f = font(18, True)
    for i, (accent, title, items, footer) in enumerate(cards):
        x = 48 + i * (cw + gap)
        rounded(d, (x, y0, x + cw, y0 + ch), 14, CARD, LINE, 1)
        d.rectangle((x, y0, x + 6, y0 + ch), fill=accent)
        d.text((x + 28, y0 + 22), title, font=title_f, fill=TEXT)
        yy = y0 + 70
        for item in items:
            d.ellipse((x + 28, yy + 6, x + 38, yy + 16), fill=accent)
            lines = wrap(d, item, body, cw - 70)
            for line in lines:
                d.text((x + 50, yy), line, font=body, fill=TEXT)
                yy += 24
            yy += 14
        # footer
        fy = y0 + ch - 78
        d.line((x + 28, fy, x + cw - 28, fy), fill=LINE, width=1)
        for line in wrap(d, footer, font(15), cw - 56):
            fy += 8
            d.text((x + 28, fy), line, font=font(15), fill=MUTED)
            fy += 18
    save(img, "logging-gap.png")


if __name__ == "__main__":
    stale = EVIDENCE / "anonymous-listing.png"
    if stale.exists():
        stale.unlink()
    exposure_path()
    access_results()
    logging_gap()
