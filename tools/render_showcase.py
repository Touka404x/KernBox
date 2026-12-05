#!/usr/bin/env python3
"""Deterministic 2400x1260 hero showcase renderer for KernBox.

Generates all 4 quiet-luxury GitHub README hero banners (ZH/EN x Dark/Light)
using pure Python stdlib + headless Chromium/Edge vector HTML/SVG rendering.

Design system:
- Direction B v3: Monolithic Android Hardware Editorial
- Matte Obsidian (#08090B) for Dark / Warm Archival Ivory (#F5F3EE) for Light
- Brushed Copper (#C4906E dark / #A3623F light) & Oxidized Sage (#65997E / #2F7A58)
- Strict >= 26px typography floor on 2400x1260 canvas for effortless ~750-890px legibility
- Authentic frameless Android punch-hole monolith slab (zero iOS artifacts)
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

WIDTH = 2400
HEIGHT = 1260
MIN_FONT_PX = 26.0

THEMES: Dict[str, Dict[str, str]] = {
    "dark": {
        "bg_base": "#08090B",
        "bg_radial_1": "radial-gradient(ellipse 1050px 1050px at 76% 50%, rgba(255, 255, 255, 0.036) 0%, rgba(255, 255, 255, 0) 64%)",
        "bg_radial_2": "radial-gradient(ellipse 900px 600px at 22% 45%, rgba(184, 132, 99, 0.020) 0%, rgba(184, 132, 99, 0) 60%)",
        "grain_opacity": "0.028",
        "ink_primary": "#F5F3EE",
        "ink_brand": "#F4F2ED",
        "ink_subhead": "#B8C0CC",
        "ink_pillar_title": "#F0EEE9",
        "ink_secondary": "#A2ABB8",
        "ink_pillar_desc": "#9EA7B5",
        "ink_spec": "#CFD6E0",
        "accent_copper": "#C89472",
        "accent_copper_strong": "#CC9774",
        "accent_copper_mark": "#C4906E",
        "accent_sage": "#65997E",
        "hairline_sep": "rgba(240, 238, 233, 0.24)",
        "hairline_footer": "rgba(240, 238, 233, 0.15)",
        # Hardware monolith (Anodized Matte Titanium Dark)
        "shadow_color": "#000000",
        "shadow_opacity": "0.80",
        "rail_s0": "#525761",
        "rail_s1": "#2D313A",
        "rail_s2": "#1A1C22",
        "rail_s3": "#262A32",
        "rail_s4": "#40454F",
        "chamfer_color": "#FFFFFF",
        "chamfer_o0": "0.38",
        "chamfer_o1": "0.12",
        "chamfer_o2": "0.05",
        "chamfer_o3": "0.14",
        "chamfer_o4": "0.24",
        "bezel_fill": "#0B0C0F",
        "bezel_stroke": "#FFFFFF",
        "bezel_stroke_op": "0.09",
        "btn_vol": "#2D3139",
        "btn_pwr": "#353942",
        "btn_accent": "#C4906E",
        "btn_accent_op": "0.72",
        # Screen inside phone (Obsidian Dark UI)
        "screen_bg": "#090A0C",
        "sheen_color": "#FFFFFF",
        "sheen_o0": "0.042",
        "sheen_o1": "0.009",
        "screen_rim_color": "#FFFFFF",
        "screen_rim_op": "0.09",
        "status_ink": "#E6E4DE",
        "status_icon": "#CFCAC2",
        "cam_outer": "#030304",
        "cam_ring": "#242830",
        "cam_lens": "#0B0E14",
        "cam_glint": "#637085",
        "app_brand_ink": "#F4F2ED",
        "app_gear_ink": "#B0B7C4",
        "app_gear_fill": "#090A0C",
        "panel_fill": "#0E1014",
        "panel_stroke": "#F0EEE9",
        "panel_stroke_op": "0.12",
        "dial_outer": "#F0EEE9",
        "dial_outer_op": "0.18",
        "dial_ticks": "#F0EEE9",
        "dial_ticks_op": "0.34",
        "dial_inner_fill": "#0A0B0E",
        "dial_inner_stroke": "#F0EEE9",
        "dial_inner_op": "0.26",
        "dial_core_stroke": "#F0EEE9",
        "dial_core_op": "0.20",
        "dial_arc": "#C4906E",
        "dial_dot": "#65997E",
        "ui_title": "#F4F2ED",
        "ui_sub": "#A2ABB8",
        "btn_fill": "#15181E",
        "btn_stroke": "#F0EEE9",
        "btn_stroke_op": "0.20",
        "btn_ink": "#EFECE6",
        "metric_div": "#F0EEE9",
        "metric_div_op": "0.12",
        "metric_val": "#F4F2ED",
        "metric_accent": "#CC9774",
        "metric_lbl": "#A2ABB8",
        "sec_title": "#DDDAD4",
        "sec_count": "#9EA7B5",
        "tile_fill": "#101217",
        "tile_stroke": "#F0EEE9",
        "tile_stroke_op": "0.11",
        "tile_icon": "#EAE8E2",
        "tile_lbl": "#C4CBD6",
        "gesture_fill": "#F0EEE9",
        "gesture_op": "0.34",
    },
    "light": {
        "bg_base": "#F5F3EE",
        "bg_radial_1": "radial-gradient(ellipse 1150px 1000px at 76% 48%, rgba(255, 255, 255, 0.72) 0%, rgba(255, 255, 255, 0) 68%)",
        "bg_radial_2": "radial-gradient(ellipse 900px 640px at 18% 36%, rgba(163, 98, 63, 0.045) 0%, rgba(163, 98, 63, 0) 62%)",
        "grain_opacity": "0.022",
        "ink_primary": "#14161A",
        "ink_brand": "#14161A",
        "ink_subhead": "#3E4450",
        "ink_pillar_title": "#181B20",
        "ink_secondary": "#4B5260",
        "ink_pillar_desc": "#505866",
        "ink_spec": "#2C313A",
        "accent_copper": "#A3623F",
        "accent_copper_strong": "#9E5C39",
        "accent_copper_mark": "#A3623F",
        "accent_sage": "#2F7A58",
        "hairline_sep": "rgba(20, 22, 26, 0.24)",
        "hairline_footer": "rgba(20, 22, 26, 0.19)",
        # Hardware monolith (Brushed Anodized Silver-Titanium Light Editorial)
        "shadow_color": "#14161A",
        "shadow_opacity": "0.20",
        "rail_s0": "#ECE9E2",
        "rail_s1": "#D6D2C9",
        "rail_s2": "#BCB7AD",
        "rail_s3": "#CFCBC2",
        "rail_s4": "#E5E1D9",
        "chamfer_color": "#6D6860",
        "chamfer_o0": "0.24",
        "chamfer_o1": "0.42",
        "chamfer_o2": "0.52",
        "chamfer_o3": "0.38",
        "chamfer_o4": "0.26",
        "bezel_fill": "#14161A",
        "bezel_stroke": "#FFFFFF",
        "bezel_stroke_op": "0.55",
        "btn_vol": "#B4AFA6",
        "btn_pwr": "#A7A299",
        "btn_accent": "#A3623F",
        "btn_accent_op": "0.88",
        # Screen inside phone (Warm Archival Ivory UI honoring ThemePalette.java #F6F3EC)
        "screen_bg": "#F8F6F1",
        "sheen_color": "#FFFFFF",
        "sheen_o0": "0.35",
        "sheen_o1": "0.08",
        "screen_rim_color": "#14161A",
        "screen_rim_op": "0.14",
        "status_ink": "#14161A",
        "status_icon": "#262A32",
        "cam_outer": "#0D0E11",
        "cam_ring": "#2B2F37",
        "cam_lens": "#141820",
        "cam_glint": "#78869C",
        "app_brand_ink": "#14161A",
        "app_gear_ink": "#444B57",
        "app_gear_fill": "#F8F6F1",
        "panel_fill": "#EFECE5",
        "panel_stroke": "#14161A",
        "panel_stroke_op": "0.12",
        "dial_outer": "#14161A",
        "dial_outer_op": "0.18",
        "dial_ticks": "#14161A",
        "dial_ticks_op": "0.34",
        "dial_inner_fill": "#FAF8F4",
        "dial_inner_stroke": "#14161A",
        "dial_inner_op": "0.24",
        "dial_core_stroke": "#14161A",
        "dial_core_op": "0.18",
        "dial_arc": "#A3623F",
        "dial_dot": "#2F7A58",
        "ui_title": "#14161A",
        "ui_sub": "#4B5260",
        "btn_fill": "#FAF8F4",
        "btn_stroke": "#14161A",
        "btn_stroke_op": "0.22",
        "btn_ink": "#14161A",
        "metric_div": "#14161A",
        "metric_div_op": "0.14",
        "metric_val": "#14161A",
        "metric_accent": "#A3623F",
        "metric_lbl": "#4B5260",
        "sec_title": "#1C2026",
        "sec_count": "#505866",
        "tile_fill": "#EFECE5",
        "tile_stroke": "#14161A",
        "tile_stroke_op": "0.12",
        "tile_icon": "#1C2026",
        "tile_lbl": "#353B46",
        "gesture_fill": "#14161A",
        "gesture_op": "0.30",
    },
}

LOCALES: Dict[str, Dict[str, str]] = {
    "zh": {
        "lang": "zh-CN",
        "headline_size": "126px",
        "headline_lh": "1.17",
        "headline_ls": "-0.018em",
        "headline_font": "'Noto Sans SC', 'Microsoft YaHei UI', sans-serif",
        "headline_l1": "一台主力机，",
        "headline_l2": "独立内核空间。",
        "subhead_size": "38px",
        "subhead_lh": "1.62",
        "subhead_l1": "Work Profile 边界构筑原子闭锁、双层隐身与微秒冻结。",
        "subhead_l2": "零 VPN 特征、零后台耗电，还原纯净独立第二系统。",
        "pillar_gap": "76px",
        "pillar_title_size": "34px",
        "p1_title": "原子闭锁",
        "p1_desc": "TPROXY",
        "p2_title": "内核隐身",
        "p2_desc": "ZERO-STL",
        "p3_title": "原位冻结",
        "p3_desc": "CGROUP V2",
        "ui_status_size": "40",
        "ui_status": "沙盒运行中",
        "ui_btn": "暂停并冻结沙盒",
        "m1_x": "208",
        "m1_val": "6",
        "m1_lbl": "隔离应用",
        "div1_x": "288",
        "m2_x": "370",
        "m2_val_size": "31",
        "m2_val": "原子闭锁",
        "m2_lbl": "零 VPN",
        "div2_x": "452",
        "m3_x": "532",
        "m3_val": "0.0%",
        "m3_lbl": "直连漏流",
        "apps_title": "工作区应用",
        "apps_count": "06 ACTIVE",
    },
    "en": {
        "lang": "en",
        "headline_size": "112px",
        "headline_lh": "1.13",
        "headline_ls": "-0.025em",
        "headline_font": "'Segoe UI', 'Noto Sans SC', sans-serif",
        "headline_l1": "One Phone,",
        "headline_l2": "Isolated Kernel Space.",
        "subhead_size": "36px",
        "subhead_lh": "1.56",
        "subhead_l1": "Fail-closed TProxy firewall, Zero-STL stealth &amp; cgroup v2 freeze.",
        "subhead_l2": "Zero VPN fingerprint, zero standby drain — a true second system.",
        "pillar_gap": "68px",
        "pillar_title_size": "33px",
        "p1_title": "Fail-Closed",
        "p1_desc": "TPROXY",
        "p2_title": "Kernel Stealth",
        "p2_desc": "ZERO-STL",
        "p3_title": "Instant Freeze",
        "p3_desc": "CGROUP V2",
        "ui_status_size": "38",
        "ui_status": "Sandbox Active",
        "ui_btn": "Pause &amp; Freeze",
        "m1_x": "188",
        "m1_val": "6",
        "m1_lbl": "Apps",
        "div1_x": "250",
        "m2_x": "358",
        "m2_val_size": "29",
        "m2_val": "Fail-Closed",
        "m2_lbl": "Zero VPN",
        "div2_x": "466",
        "m3_x": "542",
        "m3_val": "0.0%",
        "m3_lbl": "Direct Leak",
        "apps_title": "Workspace Apps",
        "apps_count": "06 ACTIVE",
    },
}


def build_html(locale_key: str, theme_key: str) -> str:
    t = THEMES[theme_key]
    l = LOCALES[locale_key]
    return f"""<!DOCTYPE html>
<html lang="{l['lang']}">
<head>
<meta charset="UTF-8" />
<style>
  * {{
    box-sizing: border-box;
    margin: 0;
    padding: 0;
  }}
  html, body {{
    width: {WIDTH}px;
    height: {HEIGHT}px;
    overflow: hidden;
    background: {t['bg_base']};
    color: {t['ink_primary']};
    font-family: 'Noto Sans SC', 'Segoe UI', 'Microsoft YaHei UI', sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: geometricPrecision;
  }}

  .canvas {{
    position: relative;
    width: {WIDTH}px;
    height: {HEIGHT}px;
    background:
      {t['bg_radial_1']},
      {t['bg_radial_2']},
      {t['bg_base']};
    overflow: hidden;
  }}

  .grain {{
    position: absolute;
    inset: 0;
    pointer-events: none;
    opacity: {t['grain_opacity']};
    background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 200 200' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E");
    background-size: 200px 200px;
  }}

  .mono {{
    font-family: 'Cascadia Mono', 'Consolas', monospace;
  }}

  .left-editorial {{
    position: absolute;
    top: 84px;
    bottom: 80px;
    left: 112px;
    width: 1272px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}

  .brand-header {{
    display: flex;
    align-items: center;
    gap: 22px;
  }}

  .brand-name {{
    font-family: 'Segoe UI', 'Noto Sans SC', sans-serif;
    font-size: 30px;
    font-weight: 600;
    letter-spacing: 0.24em;
    color: {t['ink_brand']};
  }}

  .brand-sep {{
    width: 1.5px;
    height: 26px;
    background: {t['hairline_sep']};
  }}

  .brand-platform {{
    font-size: 26px;
    font-weight: 500;
    letter-spacing: 0.10em;
    color: {t['ink_secondary']};
  }}

  .editorial-copy {{
    margin-top: -12px;
  }}

  .kicker {{
    display: flex;
    align-items: center;
    gap: 18px;
    font-size: 26px;
    font-weight: 500;
    letter-spacing: 0.16em;
    color: {t['accent_copper']};
    margin-bottom: 36px;
  }}

  .kicker-line {{
    width: 40px;
    height: 2px;
    background: {t['accent_copper']};
  }}

  .headline {{
    font-family: {l['headline_font']};
    font-size: {l['headline_size']};
    font-weight: 600;
    line-height: {l['headline_lh']};
    letter-spacing: {l['headline_ls']};
    color: {t['ink_primary']};
    margin-bottom: 42px;
    white-space: nowrap;
  }}

  .subhead {{
    font-size: {l['subhead_size']};
    font-weight: 400;
    line-height: {l['subhead_lh']};
    color: {t['ink_subhead']};
    letter-spacing: 0.005em;
  }}

  .pillars {{
    margin-top: 58px;
    display: flex;
    gap: {l['pillar_gap']};
  }}

  .pillar {{
    display: flex;
    flex-direction: column;
    gap: 10px;
  }}

  .pillar-title {{
    font-size: {l['pillar_title_size']};
    font-weight: 500;
    color: {t['ink_pillar_title']};
    letter-spacing: 0.015em;
  }}

  .pillar-desc {{
    font-size: 26px;
    font-weight: 500;
    color: {t['ink_pillar_desc']};
    letter-spacing: 0.08em;
  }}

  .spec-footer {{
    padding-top: 32px;
    border-top: 1.5px solid {t['hairline_footer']};
    display: flex;
    align-items: center;
    justify-content: space-between;
  }}

  .spec-strip {{
    font-size: 28px;
    font-weight: 500;
    letter-spacing: 0.09em;
    color: {t['ink_spec']};
  }}

  .spec-strip .sep {{
    color: {t['accent_copper_mark']};
    margin: 0 18px;
  }}

  .device-stage {{
    position: absolute;
    top: 44px;
    right: 104px;
    width: 740px;
    height: 1172px;
    overflow: visible;
  }}
</style>
</head>
<body>
  <div class="canvas">
    <div class="grain"></div>

    <main class="left-editorial">
      <header class="brand-header">
        <svg width="44" height="44" viewBox="0 0 40 40" fill="none">
          <polygon points="20,3 35,11.5 35,28.5 20,37 5,28.5 5,11.5" stroke="{t['ink_brand']}" stroke-width="1.8" stroke-opacity="0.92"/>
          <polygon points="20,10 29,15 29,25 20,30 11,25 11,15" stroke="{t['accent_copper_mark']}" stroke-width="1.8"/>
          <line x1="20" y1="3" x2="20" y2="10" stroke="{t['ink_brand']}" stroke-width="1.3" stroke-opacity="0.45"/>
          <line x1="35" y1="28.5" x2="29" y2="25" stroke="{t['ink_brand']}" stroke-width="1.3" stroke-opacity="0.45"/>
          <line x1="5" y1="28.5" x2="11" y2="25" stroke="{t['ink_brand']}" stroke-width="1.3" stroke-opacity="0.45"/>
          <circle cx="20" cy="20" r="2.8" fill="{t['ink_brand']}"/>
        </svg>
        <span class="brand-name">KERNBOX</span>
        <span class="brand-sep"></span>
        <span class="brand-platform mono">ANDROID 12–16 · ARM64</span>
      </header>

      <section class="editorial-copy">
        <div class="kicker mono">
          <span class="kicker-line"></span>
          <span>KERNEL WORK PROFILE SANDBOX</span>
        </div>
        <h1 class="headline">
          {l['headline_l1']}<br/>
          {l['headline_l2']}
        </h1>
        <p class="subhead">
          {l['subhead_l1']}<br/>
          {l['subhead_l2']}
        </p>

        <div class="pillars">
          <div class="pillar">
            <span class="pillar-title">{l['p1_title']}</span>
            <span class="pillar-desc mono">{l['p1_desc']}</span>
          </div>
          <div class="pillar">
            <span class="pillar-title">{l['p2_title']}</span>
            <span class="pillar-desc mono">{l['p2_desc']}</span>
          </div>
          <div class="pillar">
            <span class="pillar-title">{l['p3_title']}</span>
            <span class="pillar-desc mono">{l['p3_desc']}</span>
          </div>
        </div>
      </section>

      <footer class="spec-footer">
        <div class="spec-strip mono">
          4.58 MiB<span class="sep">·</span>ZERO-STL<span class="sep">·</span>NO NET/HTTP<span class="sep">·</span>12/12 VERIFIED
        </div>
      </footer>
    </main>

    <aside class="device-stage">
      <svg style="overflow: visible;" width="740" height="1172" viewBox="0 0 740 1172" fill="none" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <filter id="monolithShadow" x="-24%" y="-12%" width="148%" height="132%">
            <feDropShadow dx="0" dy="26" stdDeviation="28" flood-color="{t['shadow_color']}" flood-opacity="{t['shadow_opacity']}"/>
          </filter>
          <linearGradient id="frameRail" x1="46" y1="20" x2="694" y2="1152" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="{t['rail_s0']}"/>
            <stop offset="16%" stop-color="{t['rail_s1']}"/>
            <stop offset="48%" stop-color="{t['rail_s2']}"/>
            <stop offset="82%" stop-color="{t['rail_s3']}"/>
            <stop offset="100%" stop-color="{t['rail_s4']}"/>
          </linearGradient>
          <linearGradient id="chamferEdge" x1="48" y1="22" x2="688" y2="1150" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="{t['chamfer_color']}" stop-opacity="{t['chamfer_o0']}"/>
            <stop offset="22%" stop-color="{t['chamfer_color']}" stop-opacity="{t['chamfer_o1']}"/>
            <stop offset="55%" stop-color="{t['chamfer_color']}" stop-opacity="{t['chamfer_o2']}"/>
            <stop offset="85%" stop-color="{t['chamfer_color']}" stop-opacity="{t['chamfer_o3']}"/>
            <stop offset="100%" stop-color="{t['chamfer_color']}" stop-opacity="{t['chamfer_o4']}"/>
          </linearGradient>
          <linearGradient id="glassSheen" x1="72" y1="42" x2="620" y2="580" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="{t['sheen_color']}" stop-opacity="{t['sheen_o0']}"/>
            <stop offset="32%" stop-color="{t['sheen_color']}" stop-opacity="{t['sheen_o1']}"/>
            <stop offset="100%" stop-color="{t['sheen_color']}" stop-opacity="0"/>
          </linearGradient>
          <clipPath id="screenClip">
            <rect x="64" y="36" width="612" height="1100" rx="36"/>
          </clipPath>
        </defs>

        <!-- Physical Android side buttons -->
        <rect x="693" y="266" width="6" height="136" rx="3" fill="{t['btn_vol']}"/>
        <rect x="693" y="444" width="6" height="76" rx="3" fill="{t['btn_pwr']}"/>
        <rect x="696.4" y="458" width="2.4" height="48" rx="1.2" fill="{t['btn_accent']}" fill-opacity="{t['btn_accent_op']}"/>

        <!-- Frameless Titanium Android Monolith Chassis -->
        <g filter="url(#monolithShadow)">
          <rect x="48" y="20" width="644" height="1132" rx="48" fill="url(#frameRail)" stroke="url(#chamferEdge)" stroke-width="1.6"/>
          <rect x="53" y="25" width="634" height="1122" rx="43" fill="{t['bezel_fill']}" stroke="{t['bezel_stroke']}" stroke-opacity="{t['bezel_stroke_op']}" stroke-width="1"/>
          <rect x="64" y="36" width="612" height="1100" rx="36" fill="{t['screen_bg']}"/>
        </g>

        <!-- SCREEN CONTENT -->
        <g clip-path="url(#screenClip)">
          <rect x="64" y="36" width="612" height="1100" fill="url(#glassSheen)"/>

          <!-- Authentic Android Status Bar (12:00, centered punch-hole camera, AOSP icons) -->
          <text x="104" y="88" font-family="'Segoe UI', 'Noto Sans SC', sans-serif" font-size="26" font-weight="600" fill="{t['status_ink']}" letter-spacing="0.4">12:00</text>

          <circle cx="370" cy="78" r="11.5" fill="{t['cam_outer']}" stroke="{t['cam_ring']}" stroke-width="1.4"/>
          <circle cx="370" cy="78" r="6" fill="{t['cam_lens']}"/>
          <circle cx="368" cy="76" r="1.6" fill="{t['cam_glint']}" fill-opacity="0.62"/>

          <g transform="translate(534, 67)">
            <polygon points="0,19 19,19 19,1" fill="{t['status_icon']}"/>
            <path d="M31 6.5 C37 1.8 46 1.8 52 6.5 L41.5 19 Z" fill="{t['status_icon']}"/>
            <rect x="65" y="4" width="32" height="15" rx="2.5" fill="none" stroke="{t['status_icon']}" stroke-width="2"/>
            <rect x="68.5" y="7.5" width="22" height="8" rx="1" fill="{t['status_icon']}"/>
            <rect x="98.5" y="8" width="3" height="7" rx="1" fill="{t['status_icon']}"/>
          </g>

          <!-- KernBox App Header -->
          <g transform="translate(96, 132)">
            <svg x="0" y="0" width="36" height="36" viewBox="0 0 40 40" fill="none">
              <polygon points="20,4 34,12 34,28 20,36 6,28 6,12" stroke="{t['app_brand_ink']}" stroke-width="2.1" stroke-opacity="0.92"/>
              <polygon points="20,11 28,15.5 28,24.5 20,29 12,24.5 12,15.5" stroke="{t['accent_copper_mark']}" stroke-width="1.9"/>
              <circle cx="20" cy="20" r="2.8" fill="{t['app_brand_ink']}"/>
            </svg>
            <text x="50" y="29" font-family="'Segoe UI', 'Noto Sans SC', sans-serif" font-size="32" font-weight="600" fill="{t['app_brand_ink']}" letter-spacing="1.0">KernBox</text>

            <g transform="translate(514, 5)" stroke="{t['app_gear_ink']}" stroke-width="2" stroke-linecap="round" fill="none">
              <line x1="0" y1="5" x2="28" y2="5"/>
              <circle cx="9" cy="5" r="3.4" fill="{t['app_gear_fill']}"/>
              <line x1="0" y1="15" x2="28" y2="15"/>
              <circle cx="19" cy="15" r="3.4" fill="{t['app_gear_fill']}"/>
              <line x1="0" y1="25" x2="28" y2="25"/>
              <circle cx="11" cy="25" r="3.4" fill="{t['app_gear_fill']}"/>
            </g>
          </g>

          <!-- Primary Monochrome Instrument Chamber -->
          <rect x="96" y="196" width="548" height="502" rx="20" fill="{t['panel_fill']}" stroke="{t['panel_stroke']}" stroke-opacity="{t['panel_stroke_op']}" stroke-width="1.4"/>

          <!-- Precision Concentric Isolation Dial -->
          <g transform="translate(370, 316)">
            <circle cx="0" cy="0" r="82" stroke="{t['dial_outer']}" stroke-opacity="{t['dial_outer_op']}" stroke-width="1.5"/>
            <g stroke="{t['dial_ticks']}" stroke-opacity="{t['dial_ticks_op']}" stroke-width="1.6">
              <line x1="0" y1="-82" x2="0" y2="-72"/>
              <line x1="0" y1="72" x2="0" y2="82"/>
              <line x1="-82" y1="0" x2="-72" y2="0"/>
              <line x1="72" y1="0" x2="82" y2="0"/>
              <line x1="41" y1="-71" x2="36" y2="-62.4"/>
              <line x1="71" y1="-41" x2="62.4" y2="-36"/>
              <line x1="71" y1="41" x2="62.4" y2="36"/>
              <line x1="41" y1="71" x2="36" y2="62.4"/>
              <line x1="-41" y1="71" x2="-36" y2="62.4"/>
              <line x1="-71" y1="41" x2="-62.4" y2="36"/>
              <line x1="-71" y1="-41" x2="-62.4" y2="-36"/>
              <line x1="-41" y1="-71" x2="-36" y2="-62.4"/>
            </g>
            <circle cx="0" cy="0" r="56" fill="{t['dial_inner_fill']}" stroke="{t['dial_inner_stroke']}" stroke-opacity="{t['dial_inner_op']}" stroke-width="1.4"/>
            <path d="M 0 -56 A 56 56 0 1 1 -48.5 28" stroke="{t['dial_arc']}" stroke-width="2.8" stroke-linecap="butt" fill="none"/>
            <circle cx="0" cy="0" r="27" stroke="{t['dial_core_stroke']}" stroke-opacity="{t['dial_core_op']}" stroke-width="1.3"/>
            <circle cx="0" cy="0" r="8" fill="{t['dial_dot']}"/>
          </g>

          <text x="370" y="446" text-anchor="middle" font-family="'Noto Sans SC', 'Segoe UI', 'Microsoft YaHei UI', sans-serif" font-size="{l['ui_status_size']}" font-weight="600" fill="{t['ui_title']}" letter-spacing="1.0">{l['ui_status']}</text>
          <text x="370" y="488" text-anchor="middle" font-family="'Cascadia Mono', Consolas, monospace" font-size="26" font-weight="500" fill="{t['ui_sub']}" letter-spacing="0.6">USER 10 · TPROXY · 12/12</text>

          <!-- Restrained Monochrome Freeze Action Button -->
          <rect x="128" y="514" width="484" height="64" rx="12" fill="{t['btn_fill']}" stroke="{t['btn_stroke']}" stroke-opacity="{t['btn_stroke_op']}" stroke-width="1.4"/>
          <text x="370" y="556" text-anchor="middle" font-family="'Noto Sans SC', 'Segoe UI', 'Microsoft YaHei UI', sans-serif" font-size="28" font-weight="500" fill="{t['btn_ink']}" letter-spacing="0.8">{l['ui_btn']}</text>

          <!-- 3 Bold Monochrome Telemetry Readouts -->
          <line x1="128" y1="600" x2="612" y2="600" stroke="{t['metric_div']}" stroke-opacity="{t['metric_div_op']}" stroke-width="1.3"/>
          <g font-family="'Noto Sans SC', 'Segoe UI', 'Microsoft YaHei UI', sans-serif" text-anchor="middle">
            <text x="{l['m1_x']}" y="642" font-family="'Cascadia Mono', Consolas, monospace" font-size="34" font-weight="600" fill="{t['metric_val']}">{l['m1_val']}</text>
            <text x="{l['m1_x']}" y="678" font-size="26" font-weight="450" fill="{t['metric_lbl']}">{l['m1_lbl']}</text>

            <line x1="{l['div1_x']}" y1="616" x2="{l['div1_x']}" y2="680" stroke="{t['metric_div']}" stroke-opacity="{t['metric_div_op']}" stroke-width="1.3"/>

            <text x="{l['m2_x']}" y="642" font-size="{l['m2_val_size']}" font-weight="600" fill="{t['metric_accent']}">{l['m2_val']}</text>
            <text x="{l['m2_x']}" y="678" font-size="26" font-weight="450" fill="{t['metric_lbl']}">{l['m2_lbl']}</text>

            <line x1="{l['div2_x']}" y1="616" x2="{l['div2_x']}" y2="680" stroke="{t['metric_div']}" stroke-opacity="{t['metric_div_op']}" stroke-width="1.3"/>

            <text x="{l['m3_x']}" y="642" font-family="'Cascadia Mono', Consolas, monospace" font-size="34" font-weight="600" fill="{t['metric_val']}">{l['m3_val']}</text>
            <text x="{l['m3_x']}" y="678" font-size="26" font-weight="450" fill="{t['metric_lbl']}">{l['m3_lbl']}</text>
          </g>

          <!-- Workspace Apps Grid -->
          <text x="98" y="750" font-family="'Noto Sans SC', 'Segoe UI', 'Microsoft YaHei UI', sans-serif" font-size="28" font-weight="600" fill="{t['sec_title']}" letter-spacing="0.6">{l['apps_title']}</text>
          <text x="642" y="750" text-anchor="end" font-family="'Cascadia Mono', Consolas, monospace" font-size="26" font-weight="500" fill="{t['sec_count']}" letter-spacing="0.8">{l['apps_count']}</text>

          <!-- Row 1 Tiles -->
          <g transform="translate(96, 774)">
            <rect width="172" height="142" rx="16" fill="{t['tile_fill']}" stroke="{t['tile_stroke']}" stroke-opacity="{t['tile_stroke_op']}" stroke-width="1.3"/>
            <polygon points="73,32 105,50 73,68" fill="none" stroke="{t['tile_icon']}" stroke-width="2.2" stroke-linejoin="round"/>
            <line x1="80" y1="36" x2="93" y2="57" stroke="{t['tile_icon']}" stroke-width="1.5" stroke-opacity="0.58"/>
            <text x="86" y="116" text-anchor="middle" font-family="'Segoe UI', sans-serif" font-size="26" font-weight="500" fill="{t['tile_lbl']}">Store</text>
          </g>
          <g transform="translate(284, 774)">
            <rect width="172" height="142" rx="16" fill="{t['tile_fill']}" stroke="{t['tile_stroke']}" stroke-opacity="{t['tile_stroke_op']}" stroke-width="1.3"/>
            <circle cx="86" cy="50" r="19" fill="none" stroke="{t['tile_icon']}" stroke-width="2.1"/>
            <ellipse cx="86" cy="50" rx="9" ry="19" fill="none" stroke="{t['tile_icon']}" stroke-width="1.6" stroke-opacity="0.68"/>
            <line x1="67" y1="50" x2="105" y2="50" stroke="{t['tile_icon']}" stroke-width="1.6" stroke-opacity="0.68"/>
            <text x="86" y="116" text-anchor="middle" font-family="'Segoe UI', sans-serif" font-size="26" font-weight="500" fill="{t['tile_lbl']}">Chrome</text>
          </g>
          <g transform="translate(472, 774)">
            <rect width="172" height="142" rx="16" fill="{t['tile_fill']}" stroke="{t['tile_stroke']}" stroke-opacity="{t['tile_stroke_op']}" stroke-width="1.3"/>
            <line x1="71" y1="35" x2="101" y2="65" stroke="{t['tile_icon']}" stroke-width="2.4" stroke-linecap="square"/>
            <line x1="101" y1="35" x2="71" y2="65" stroke="{t['tile_icon']}" stroke-width="2.4" stroke-linecap="square"/>
            <text x="86" y="116" text-anchor="middle" font-family="'Segoe UI', sans-serif" font-size="26" font-weight="500" fill="{t['tile_lbl']}">X</text>
          </g>

          <!-- Row 2 Tiles -->
          <g transform="translate(96, 932)">
            <rect width="172" height="142" rx="16" fill="{t['tile_fill']}" stroke="{t['tile_stroke']}" stroke-opacity="{t['tile_stroke_op']}" stroke-width="1.3"/>
            <polygon points="66,50 104,34 97,66 83,56" fill="none" stroke="{t['tile_icon']}" stroke-width="2.1" stroke-linejoin="round"/>
            <line x1="104" y1="34" x2="83" y2="56" stroke="{t['tile_icon']}" stroke-width="1.6" stroke-opacity="0.68"/>
            <text x="86" y="116" text-anchor="middle" font-family="'Segoe UI', sans-serif" font-size="26" font-weight="500" fill="{t['tile_lbl']}">Telegram</text>
          </g>
          <g transform="translate(284, 932)">
            <rect width="172" height="142" rx="16" fill="{t['tile_fill']}" stroke="{t['tile_stroke']}" stroke-opacity="{t['tile_stroke_op']}" stroke-width="1.3"/>
            <path d="M86 31 C88.5 44 92 47.5 105 50 C92 52.5 88.5 56 86 69 C83.5 56 80 52.5 67 50 C80 47.5 83.5 44 86 31 Z" fill="none" stroke="{t['tile_icon']}" stroke-width="2.1" stroke-linejoin="round"/>
            <text x="86" y="116" text-anchor="middle" font-family="'Segoe UI', sans-serif" font-size="26" font-weight="500" fill="{t['tile_lbl']}">Gemini</text>
          </g>
          <g transform="translate(472, 932)">
            <rect width="172" height="142" rx="16" fill="{t['tile_fill']}" stroke="{t['tile_stroke']}" stroke-opacity="{t['tile_stroke_op']}" stroke-width="1.3"/>
            <rect x="67" y="36" width="38" height="28" rx="3.5" fill="none" stroke="{t['tile_icon']}" stroke-width="2.1"/>
            <polyline points="74,45 80,50 74,55" fill="none" stroke="{t['tile_icon']}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            <line x1="85" y1="55" x2="96" y2="55" stroke="{t['tile_icon']}" stroke-width="2"/>
            <text x="86" y="116" text-anchor="middle" font-family="'Segoe UI', sans-serif" font-size="26" font-weight="500" fill="{t['tile_lbl']}">Shell</text>
          </g>

          <!-- Authentic Android Gesture Bar -->
          <rect x="295" y="1108" width="150" height="5" rx="2.5" fill="{t['gesture_fill']}" fill-opacity="{t['gesture_op']}"/>
        </g>

        <!-- Fine Screen Rim -->
        <rect x="64" y="36" width="612" height="1100" rx="36" fill="none" stroke="{t['screen_rim_color']}" stroke-opacity="{t['screen_rim_op']}" stroke-width="1"/>
      </svg>
    </aside>
  </div>
</body>
</html>
"""


def find_browser(explicit: Optional[str] = None) -> str:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p)
        raise FileNotFoundError(f"Specified browser not found: {explicit}")

    candidates: List[str] = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ]
    for bin_name in ("chromium", "chromium-browser", "google-chrome", "microsoft-edge", "msedge"):
        found = shutil.which(bin_name)
        if found:
            candidates.append(found)

    for c in candidates:
        if Path(c).is_file():
            return c
    raise RuntimeError(
        "No headless Chromium/Edge binary found. Install Edge/Chrome or pass --browser."
    )


def audit_font_floor(html: str, label: str) -> Tuple[float, float]:
    matches = re.findall(r'font-size\s*[:=]\s*"?(\d+(?:\.\d+)?)', html)
    if not matches:
        raise ValueError(f"{label}: no font-size declarations found")
    sizes = sorted(float(m) for m in matches)
    if sizes[0] < MIN_FONT_PX:
        raise ValueError(
            f"{label}: font size {sizes[0]}px violates hard floor >= {MIN_FONT_PX}px"
        )
    return sizes[0], sizes[-1]


def read_png_dimensions(path: Path) -> Tuple[int, int]:
    with path.open("rb") as fh:
        header = fh.read(24)
    if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Invalid PNG output: {path}")
    w, h = struct.unpack(">II", header[16:24])
    return w, h


def render_html_to_png(browser: str, html_path: Path, png_path: Path, profile_dir: Path) -> None:
    url = html_path.resolve().as_uri()
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--force-device-scale-factor=1",
        f"--window-size={WIDTH},{HEIGHT}",
        f"--user-data-dir={profile_dir}",
        f"--screenshot={png_path}",
        url,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0 or not png_path.is_file():
        raise RuntimeError(
            f"Headless render failed for {png_path.name} (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    w, h = read_png_dimensions(png_path)
    if (w, h) != (WIDTH, HEIGHT):
        raise RuntimeError(
            f"Unexpected PNG dimensions for {png_path.name}: got {w}x{h}, expected {WIDTH}x{HEIGHT}"
        )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically render all 4 KernBox 2400x1260 showcase banners."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "assets",
        help="Output directory for kernbox-showcase-{zh,en}-{dark,light}.png",
    )
    parser.add_argument(
        "--browser",
        type=str,
        default=None,
        help="Optional explicit path to Chromium/Edge executable",
    )
    parser.add_argument(
        "--write-default",
        action="store_true",
        help="Also copy kernbox-showcase-zh-dark.png to kernbox-showcase.png",
    )
    args = parser.parse_args(argv)

    browser = find_browser(args.browser)
    out_dir: Path = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    variants = [
        ("zh", "dark"),
        ("zh", "light"),
        ("en", "dark"),
        ("en", "light"),
    ]

    with tempfile.TemporaryDirectory(prefix="kernbox_showcase_") as tmp:
        tmp_path = Path(tmp)
        profile_dir = tmp_path / "browser_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)

        for locale_key, theme_key in variants:
            name = f"kernbox-showcase-{locale_key}-{theme_key}"
            html = build_html(locale_key, theme_key)
            min_px, max_px = audit_font_floor(html, name)
            html_path = tmp_path / f"{name}.html"
            png_path = out_dir / f"{name}.png"
            html_path.write_text(html, encoding="utf-8", newline="\n")
            render_html_to_png(browser, html_path, png_path, profile_dir)
            size_kb = png_path.stat().st_size / 1024.0
            print(
                f"[OK] {png_path.name} ({WIDTH}x{HEIGHT}, {size_kb:.1f} KiB, "
                f"fonts {min_px:.0f}..{max_px:.0f}px)"
            )

    if args.write_default:
        default_dst = out_dir / "kernbox-showcase.png"
        shutil.copy2(out_dir / "kernbox-showcase-zh-dark.png", default_dst)
        print(f"[OK] {default_dst.name} (copy of kernbox-showcase-zh-dark.png)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
