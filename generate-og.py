from PIL import Image, ImageDraw, ImageFont, ImageFilter
import os

W, H = 1200, 630

bg = (5, 13, 12)
teal = (78, 205, 196)

img = Image.new("RGB", (W, H), bg)

# Soft teal glows
glow = Image.new("RGB", (W, H), bg)
g = ImageDraw.Draw(glow)

g.ellipse((-200, -250, 700, 450), fill=(22, 70, 66))
g.ellipse((600, 300, 1400, 900), fill=(16, 52, 49))

glow = glow.filter(ImageFilter.GaussianBlur(120))
img = Image.blend(img, glow, 0.9)

d = ImageDraw.Draw(img)

# Border frame
d.rounded_rectangle(
    (28, 28, W - 28, H - 28),
    radius=28,
    outline=(40, 110, 105),
    width=2
)

# Font paths (Termux DejaVu)
font_dir = "/data/data/com.termux/files/usr/share/fonts/TTF"

bold = f"{font_dir}/DejaVuSans-Bold.ttf"
reg = f"{font_dir}/DejaVuSans.ttf"
mono = f"{font_dir}/DejaVuSansMono.ttf"
# Logo icon
try:
    ic = Image.open("public/icons/icon-192.png").convert("RGBA")
    ic = ic.resize((120, 120))
    img.paste(ic, (90, 90), ic)
except Exception as e:
    print("Icon error:", e)

# Redraw after pasting icon
d = ImageDraw.Draw(img)

# Logo text
f_logo = ImageFont.truetype(bold, 54)

d.text(
    (236, 112),
    "M I U T",
    font=f_logo,
    fill=(255, 255, 255)
)

# Main heading
f_h = ImageFont.truetype(bold, 74)

d.text(
    (90, 270),
    "Private, encrypted",
    font=f_h,
    fill=(235, 250, 248)
)

d.text(
    (90, 358),
    "chat rooms.",
    font=f_h,
    fill=teal
)

# Subtitle
f_s = ImageFont.truetype(reg, 32)

d.text(
    (92, 468),
    "No account. No phone number. Free in your browser.",
    font=f_s,
    fill=(150, 196, 192)
)

# Encryption badge
f_c = ImageFont.truetype(mono, 26)

chip = "AES-256-GCM  •  end-to-end encrypted"
tw = d.textlength(chip, font=f_c)

d.rounded_rectangle(
    (90, 538, 90 + tw + 48, 538 + 52),
    radius=26,
    fill=(14, 36, 34),
    outline=teal,
    width=2
)

d.text(
    (114, 550),
    chip,
    font=f_c,
    fill=teal
)

# Save image
output = "public/icons/og-card.png"

img.save(output, optimize=True)

print(
    "Generated:",
    output,
    img.size,
    f"{os.path.getsize(output) // 1024} KB"
)
