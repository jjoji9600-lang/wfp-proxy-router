#!/usr/bin/env python3
"""
生成 WFP Proxy Router 多分辨率 Windows 应用图标 (src/app.ico)。
设计：深海蓝到青蓝渐变圆角底座 + 半透明盾牌轮廓 + 居中高对比度分流路由双箭头。
采用 1024x1024 超采样绘制后缩放至 256/64/48/32/24/16，确保小尺寸依旧清晰锐利。
"""

import argparse
import os
from PIL import Image, ImageDraw

SIZE = 1024


def make_gradient(size: int, c_top: tuple[int, int, int], c_bottom: tuple[int, int, int]) -> Image.Image:
    """生成左上到右下的平滑双色线性渐变画布。"""
    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    px = grad.load()
    denom = float((size - 1) * 2)
    for y in range(size):
        for x in range(size):
            t = (x + y) / denom
            r = int(c_top[0] + (c_bottom[0] - c_top[0]) * t)
            g = int(c_top[1] + (c_bottom[1] - c_top[1]) * t)
            b = int(c_top[2] + (c_bottom[2] - c_top[2]) * t)
            px[x, y] = (r, g, b, 255)
    return grad


def draw_icon() -> Image.Image:
    # 1. 圆角矩形底座遮罩
    pad = 48
    radius = 210
    mask = Image.new("L", (SIZE, SIZE), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.rounded_rectangle([pad, pad, SIZE - pad, SIZE - pad], radius=radius, fill=255)

    bg = make_gradient(SIZE, (16, 46, 118), (12, 168, 206))
    img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    img.paste(bg, (0, 0), mask)

    overlay = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    d = ImageDraw.Draw(overlay)

    # 2. 顶部微光高光边，增加层次感
    d.rounded_rectangle(
        [pad + 6, pad + 6, SIZE - pad - 6, SIZE - pad - 6],
        radius=radius - 4,
        outline=(255, 255, 255, 58),
        width=12,
    )

    # 3. 柔和居中盾牌轮廓（象征 WFP 内核级安全拦截与规则控制）
    shield = [
        (512, 148),
        (824, 248),
        (802, 540),
        (706, 712),
        (512, 868),
        (318, 712),
        (222, 540),
        (200, 248),
    ]
    d.polygon(shield, fill=(255, 255, 255, 34))
    # 用首尾重叠段落 + curve 连接，消除顶部闭合缺口
    d.line(shield + [shield[0], shield[1]], fill=(230, 250, 255, 232), width=26, joint="curve")

    # 4. 居中“分流路由双箭头”：左侧主干 -> 上方亮青代理箭头 + 下方纯白直连箭头
    # 主干入口（水平圆端）
    trunk_w = 52
    d.ellipse([296 - 30, 504 - 30, 296 + 30, 504 + 30], fill=(255, 255, 255, 255))
    d.line([(296, 504), (446, 504)], fill=(255, 255, 255, 255), width=trunk_w)

    # 上分叉：代理路径（高亮荧光青）
    proxy_color = (104, 255, 230, 255)
    d.line([(438, 504), (528, 396), (636, 396)], fill=proxy_color, width=50, joint="curve")
    d.polygon([(706, 396), (618, 326), (618, 466)], fill=proxy_color)

    # 下分叉：直连路径（纯白）
    direct_color = (255, 255, 255, 255)
    d.line([(438, 504), (528, 612), (636, 612)], fill=direct_color, width=50, joint="curve")
    d.polygon([(706, 612), (618, 542), (618, 682)], fill=direct_color)

    # 中心分流节点（深蓝内芯 + 白环，强化路由分流视觉焦点）
    d.ellipse([446 - 42, 504 - 42, 446 + 42, 504 + 42], fill=(255, 255, 255, 255))
    d.ellipse([446 - 20, 504 - 20, 446 + 20, 504 + 20], fill=(16, 74, 150, 255))

    return Image.alpha_composite(img, overlay)


def main() -> None:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    default_out = os.path.join(os.path.dirname(script_dir), "src", "app.ico")

    parser = argparse.ArgumentParser(description="生成 WFP Proxy Router 多尺寸 ICO 图标")
    parser.add_argument("--out", default=default_out, help="输出 .ico 路径")
    parser.add_argument("--preview", default=None, help="可选：输出 256x256 PNG 预览图路径")
    args = parser.parse_args()

    img = draw_icon()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (256, 256)]
    img.save(args.out, format="ICO", sizes=sizes)
    print(f"Generated ICO: {args.out} (sizes={[s[0] for s in sizes]})")

    if args.preview:
        os.makedirs(os.path.dirname(os.path.abspath(args.preview)), exist_ok=True)
        img.resize((256, 256), Image.Resampling.LANCZOS).save(args.preview, format="PNG")
        print(f"Generated preview PNG: {args.preview}")


if __name__ == "__main__":
    main()
