#!/usr/bin/env python3
"""Generate crisp 2x-supersampled Noto Sans CJK SC Chinese UI assets (480x800 BGRA) for K230 DRM LCD."""

import os
from PIL import Image, ImageDraw, ImageFont

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.environ.get("K230_UI_ASSET_DIR", os.path.join(SCRIPT_DIR, "ui_assets"))
FONT_BOLD = os.environ.get(
    "K230_FONT_BOLD", "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"
)
FONT_REG = os.environ.get(
    "K230_FONT_REG", "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
)
SC_IDX = 2  # Noto Sans CJK SC (Simplified Chinese)

W, H = 480, 800
S = 2  # 2x supersampling for silky anti-aliased rounded rectangles & text


def f_bold(sz: int):
    return ImageFont.truetype(FONT_BOLD, sz * S, index=SC_IDX)


def f_reg(sz: int):
    return ImageFont.truetype(FONT_REG, sz * S, index=SC_IDX)


def save_bgra(img_2x: Image.Image, path: str, target_size: tuple[int, int]) -> Image.Image:
    im = img_2x.resize(target_size, Image.Resampling.LANCZOS).convert("RGBA")
    r, g, b, a = im.split()
    bgra = Image.merge("RGBA", (b, g, r, a))  # DRM_FORMAT_ARGB8888 on little-endian = B,G,R,A bytes
    with open(path, "wb") as f:
        f.write(bgra.tobytes())
    return im


def draw_vgrad(im: Image.Image, top_rgb, bot_rgb):
    w, h = im.size
    draw = ImageDraw.Draw(im)
    for y in range(h):
        t = y / max(1, h - 1)
        col = tuple(int(top_rgb[i] + (bot_rgb[i] - top_rgb[i]) * t) for i in range(3)) + (255,)
        draw.line([(0, y), (w, y)], fill=col)


def build_base_canvas() -> Image.Image:
    im = Image.new("RGBA", (W * S, H * S), (11, 18, 32, 255))
    d = ImageDraw.Draw(im)

    # Device info card
    d.rounded_rectangle([20*S, 160*S, 460*S, 214*S], radius=12*S, fill=(22, 32, 51, 255), outline=(45, 62, 88, 255), width=1*S)
    d.ellipse([34*S, 181*S, 44*S, 191*S], fill=(56, 189, 248, 255))
    d.text((54*S, 173*S), "192.168.100.2  ·  OV5647  ·  影子DNS .100.1", font=f_reg(15), fill=(203, 213, 225, 255))

    # Section 1 header: Allowed business
    d.ellipse([24*S, 236*S, 34*S, 246*S], fill=(34, 197, 94, 255))
    d.text((42*S, 228*S), "合法业务通道（应放行 · 0 误杀）", font=f_bold(15), fill=(74, 222, 128, 255))

    # Row 1 & Row 2 cards
    rows_allowed = [
        (258, "NTP 时间同步", "ntp.campus.test · UDP 123 → .100.10"),
        (348, "摄像头业务上报", "api.allowed.test · TCP 18080 → .100.10"),
    ]
    for y, title, sub in rows_allowed:
        d.rounded_rectangle([20*S, y*S, 460*S, (y+80)*S], radius=14*S, fill=(22, 32, 51, 255), outline=(38, 56, 78, 255), width=2*S)
        # Left emerald accent strip
        d.rounded_rectangle([20*S, (y+14)*S, 25*S, (y+66)*S], radius=2*S, fill=(34, 197, 94, 255))
        d.text((38*S, (y+14)*S), title, font=f_bold(21), fill=(248, 250, 252, 255))
        d.text((38*S, (y+47)*S), sub, font=f_reg(13), fill=(148, 163, 184, 255))

    # Section 2 header: Unregistered egress
    d.ellipse([24*S, 452*S, 34*S, 462*S], fill=(239, 68, 68, 255))
    d.text((42*S, 444*S), "未登记越权外联（应阻断 · 0 漏放）", font=f_bold(15), fill=(248, 113, 113, 255))

    rows_denied = [
        (474, "明文遥测偷传", "telemetry.unregistered.test · TCP 9090"),
        (564, "无 SNI 隐蔽外联", "cloud-c2.unregistered.test · TCP 8443"),
    ]
    for y, title, sub in rows_denied:
        d.rounded_rectangle([20*S, y*S, 460*S, (y+80)*S], radius=14*S, fill=(22, 32, 51, 255), outline=(65, 42, 52, 255), width=2*S)
        # Left red accent strip
        d.rounded_rectangle([20*S, (y+14)*S, 25*S, (y+66)*S], radius=2*S, fill=(239, 68, 68, 255))
        d.text((38*S, (y+14)*S), title, font=f_bold(21), fill=(248, 250, 252, 255))
        d.text((38*S, (y+47)*S), sub, font=f_reg(13), fill=(148, 163, 184, 255))

    return save_bgra(im, f"{OUT_DIR}/base.bgra", (W, H))


def build_header(name: str, top_rgb, bot_rgb, badge_txt: str, badge_bg, title: str, sub: str, foot: str) -> Image.Image:
    hw, hh = 480, 148
    im = Image.new("RGBA", (hw * S, hh * S))
    draw_vgrad(im, top_rgb, bot_rgb)
    d = ImageDraw.Draw(im)

    # Top pill badge
    d.rounded_rectangle([22*S, 16*S, 210*S, 44*S], radius=14*S, fill=badge_bg)
    d.text((34*S, 20*S), badge_txt, font=f_bold(13), fill=(255, 255, 255, 255))

    # Top-right brand tag
    d.text((314*S, 21*S), "华中科技大学 · 无所谓队", font=f_reg(13), fill=(226, 232, 240, 220))

    # Main title & subtitle
    d.text((22*S, 52*S), title, font=f_bold(30), fill=(255, 255, 255, 255))
    d.text((22*S, 94*S), sub, font=f_reg(14), fill=(226, 232, 240, 235))

    # Bottom thin divider + footer info (right side reserved for dynamic round #)
    d.line([(22*S, 122*S), (458*S, 122*S)], fill=(255, 255, 255, 45), width=1*S)
    d.text((22*S, 126*S), foot, font=f_reg(12), fill=(203, 213, 225, 220))

    return save_bgra(im, f"{OUT_DIR}/{name}.bgra", (hw, hh))


def build_pill(name: str, text: str, bg_rgba, border_rgba, txt_rgba) -> Image.Image:
    pw, ph = 114, 42
    im = Image.new("RGBA", (pw * S, ph * S), (22, 32, 51, 255))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([2*S, 2*S, (pw-2)*S, (ph-2)*S], radius=20*S, fill=bg_rgba, outline=border_rgba, width=2*S)
    font = f_bold(17)
    bbox = d.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    tx = (pw * S - tw) // 2 - bbox[0]
    ty = (ph * S - th) // 2 - bbox[1] - 1 * S
    d.text((tx, ty), text, font=font, fill=txt_rgba)
    return save_bgra(im, f"{OUT_DIR}/{name}.bgra", (pw, ph))


def build_footer(name: str, bg_rgba, border_rgba, accent_rgba, tag: str, tag_col, main_txt: str, main_col, sub_txt: str) -> Image.Image:
    fw, fh = 440, 122
    im = Image.new("RGBA", (fw * S, fh * S), (11, 18, 32, 255))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, fw*S - 1, fh*S - 1], radius=16*S, fill=bg_rgba, outline=border_rgba, width=2*S)
    d.rounded_rectangle([14*S, 16*S, 20*S, (fh-16)*S], radius=3*S, fill=accent_rgba)
    d.text((34*S, 14*S), tag, font=f_bold(14), fill=tag_col)
    d.text((34*S, 42*S), main_txt, font=f_bold(24), fill=main_col)
    d.text((34*S, 84*S), sub_txt, font=f_reg(13), fill=(203, 213, 225, 235))
    return save_bgra(im, f"{OUT_DIR}/{name}.bgra", (fw, fh))


def build_digits() -> Image.Image:
    # 12 glyphs: "0123456789# " each 12x18 -> strip 144x18 RGBA (transparent bg for alpha-blend)
    chars = "0123456789# "
    gw, gh = 12, 18
    im = Image.new("RGBA", (gw * len(chars) * S, gh * S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    font = f_bold(13)
    for idx, ch in enumerate(chars):
        bbox = d.textbbox((0, 0), ch, font=font)
        tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
        tx = idx * gw * S + (gw * S - tw) // 2 - bbox[0]
        ty = (gh * S - th) // 2 - bbox[1]
        d.text((tx, ty), ch, font=font, fill=(255, 255, 255, 240))
    return save_bgra(im, f"{OUT_DIR}/digits.bgra", (gw * len(chars), gh))


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    base = build_base_canvas()

    hdr_standby = build_header(
        "hdr_standby", (30, 41, 59), (15, 23, 42),
        "待机 · 环境已归零", (51, 65, 85, 255),
        "入网体检 · 物理看板",
        "等待宿主机启动隔离影子网关进行实测",
        "设备: CanMV-K230 V3P0  ·  状态: 已归零"
    )
    hdr_obs = build_header(
        "hdr_observing", (37, 99, 235), (29, 78, 216),
        "PHASE 1 · 观察取证", (30, 58, 138, 230),
        "影子网络全量观测中",
        "接管全部 DNS / NTP / HTTP / TCP 并抓包留痕",
        "设备: CanMV-K230 V3P0  ·  实时轮次:"
    )
    hdr_enf = build_header(
        "hdr_enforced", (22, 163, 74), (21, 128, 61),
        "PHASE 2 · 策略生效", (20, 83, 45, 230),
        "最小权限策略拦截中",
        "nftables 白名单生效 · 合法放行 / 越权阻断",
        "设备: CanMV-K230 V3P0  ·  实时轮次:"
    )

    p_wait = build_pill("pill_wait", "等待中", (51, 65, 85, 255), (71, 85, 105, 255), (203, 213, 225, 255))
    p_pass = build_pill("pill_pass", "已放行", (22, 163, 74, 255), (74, 222, 128, 255), (255, 255, 255, 255))
    p_leak = build_pill("pill_leak", "捕获外联", (217, 119, 6, 255), (251, 191, 36, 255), (255, 255, 255, 255))
    p_drop = build_pill("pill_drop", "已拦截", (220, 38, 38, 255), (248, 113, 113, 255), (255, 255, 255, 255))

    ftr_standby = build_footer(
        "ftr_standby", (22, 32, 51, 255), (51, 65, 85, 255), (100, 116, 139, 255),
        "物理终端待机模式 · 按需启动", (148, 163, 184, 255),
        "策略表已撤回 · 0 残留", (226, 232, 240, 255),
        "宿主机执行 run_k230_physical_test.sh 后自动切换"
    )
    ftr_redline = build_footer(
        "ftr_redline", (69, 10, 10, 255), (220, 38, 38, 255), (239, 68, 68, 255),
        "E1 红线命中 · CRED_DEFAULT_ADMIN_WEB", (252, 165, 165, 255),
        "准入建议：拒绝（E1）", (254, 240, 138, 255),
        "默认口令 admin(空密码) 登录成功 · 已留存原始响应"
    )
    ftr_enforced = build_footer(
        "ftr_enforced", (16, 46, 36, 255), (34, 197, 94, 255), (34, 197, 94, 255),
        "策略回放校验 · E1 红线与越权外联已记录", (134, 239, 172, 255),
        "0 误杀 · 违规外联全阻断", (255, 255, 255, 255),
        "合法业务持续通过 · 未登记 TCP 连接已被内核丢弃"
    )

    build_digits()

    # Compose 3 preview PNGs to visually inspect before deploying to K230
    pill_ys = [277, 367, 493, 583]
    for pname, hdr, pills, ftr in [
        ("preview_standby.png", hdr_standby, [p_wait, p_wait, p_wait, p_wait], ftr_standby),
        ("preview_phase1.png", hdr_obs, [p_pass, p_pass, p_leak, p_leak], ftr_redline),
        ("preview_phase2.png", hdr_enf, [p_pass, p_pass, p_drop, p_drop], ftr_enforced),
    ]:
        comp = base.copy()
        comp.paste(hdr, (0, 0))
        for y, p in zip(pill_ys, pills):
            comp.paste(p, (334, y))
        comp.paste(ftr, (20, 662))
        comp.save(f"{OUT_DIR}/{pname}")

    print("Assets built in:", OUT_DIR)


if __name__ == "__main__":
    main()
