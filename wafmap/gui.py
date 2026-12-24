"""Web interface for wafmap (served by the `wafmap-gui` command)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import secrets
import sys
import threading
import time
import traceback
from datetime import datetime
from importlib import resources
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

import requests
from flask import Flask, Response, jsonify, redirect, request

from .discovery import (
    describe_request_error,
    dns_failure_note,
    dns_summary,
    group_vendors,
    run_discovery,
    sendable as sendable_url,
    split_by_confidence,
)
from .rate_limiter import MAX_RPS, MAX_RUNTIME_SECONDS, RATE_LIMIT_USER_AGENT, test_rate_limiter
from .request_options import (RequestOptionError, RequestOptions, build as build_request_options, check_user_agent,
                              shown_address)
from .report import client_ja4, json_document, now_timestamp, render_html_report
from . import signature_tests as sigtest
from . import evasion
from . import WEBSITE_URL, __version__, user_agent as wafmap_user_agent

GUI_USER_AGENT = wafmap_user_agent()

DEFAULT_TIMEOUT = 5

HTML_PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <meta name="theme-color" content="#080F26">
  <title>wafmap</title>
  <link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48 64x64">
  <link rel="icon" href="/static/brand/favicon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="/static/brand/apple-touch-icon.png">
  <link rel="manifest" href="/static/brand/site.webmanifest">
  <style>
    :root {
      /* Brand: navy base, white text, mint accent for interactive elements. */
      --ink: #080F26;
      --side: #0a1330;
      --plate: #0f1937;
      --plate-2: #142143;
      --line: #243156;
      --line-strong: #34426a;
      --text: #eef2f8;
      --muted: #c3cbe0;
      --faint: #93a0c0;
      --signal: #00DABC;
      --signal-hover: #3ee5cd;
      --on-signal: #080F26;
      /* Result colours: never teal or mint, so the brand never reads as a verdict. */
      --defense: #a9b9ff;
      --through: #f0795e;
      --unknown: #c3cbe0;
      --idle: #5e6b8f;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif;
      --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    [hidden] { display: none !important; }
    html { background: var(--ink); }
    body { margin: 0; color: var(--text); font: 15px/1.5 var(--sans); -webkit-font-smoothing: antialiased; }
    a { color: var(--signal); text-underline-offset: 3px; }
    a:hover { color: var(--signal-hover); }
    :focus-visible { outline: 2px solid var(--signal); outline-offset: 2px; }
    h1:focus { outline: none; }
    .mono { font-family: var(--mono); }
    .muted { color: var(--muted); }

    /* Shell: the checks down the side, one site across the top. */
    .app { display: grid; grid-template-columns: 236px minmax(0, 1fr); min-height: 100vh; }
    .side { display: flex; flex-direction: column; gap: 4px; padding: 20px 12px 16px; background: var(--side); border-right: 1px solid var(--line); }
    .logo { margin: 0 0 18px 2px; line-height: 0; }
    .logo img { display: block; height: 34px; width: auto; }
    .side-label { padding: 0 12px 6px; color: var(--faint); font-size: .8rem; }
    .nav {
      appearance: none; border: 0; background: none; color: var(--text); font: inherit; text-align: left; cursor: pointer;
      display: flex; gap: 12px; align-items: flex-start; padding: 10px 12px; border-radius: 8px;
    }
    .nav svg { flex: none; margin-top: 3px; stroke: var(--faint); }
    .nav b { display: block; font-weight: 600; }
    .nav small { display: block; color: var(--muted); font-size: .8rem; }
    .nav:hover { background: var(--plate); }
    .nav[aria-current="page"] { background: var(--plate-2); }
    .nav[aria-current="page"] svg { stroke: var(--signal); }
    .foot { margin: auto 12px 0; padding-top: 14px; border-top: 1px solid var(--line); display: grid; gap: 2px; color: var(--faint); font-size: .8rem; }
    .foot a { color: var(--muted); }
    .foot a:hover { color: var(--text); }
    main { min-width: 0; display: flex; flex-direction: column; }
    .sitebar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; padding: 12px 40px; border-bottom: 1px solid var(--line); }
    .sitebar .label, .sitebar .said { color: var(--faint); font-size: .8rem; }
    .sitebar b { font: 400 1rem var(--mono); overflow-wrap: anywhere; }
    .sitebar .push { margin-left: auto; display: flex; flex-wrap: wrap; gap: 4px 16px; }
    .link { appearance: none; border: 0; background: none; padding: 0; color: var(--signal); font: inherit; font-size: .87rem; cursor: pointer; text-decoration: underline; text-underline-offset: 3px; }
    .link:hover { color: var(--signal-hover); }
    .view { padding: 32px 40px 56px; }
    .view > [data-part] { display: grid; grid-template-columns: minmax(0, 1fr); gap: 24px; }
    h1 { margin: 0; font-size: 1.75rem; line-height: 1.2; font-weight: 650; letter-spacing: -.01em; }
    h2 { margin: 0 0 10px; font-size: 1rem; font-weight: 650; }
    h3 { margin: 0; font-size: .87rem; font-weight: 600; }
    .lede { margin: 8px 0 0; color: var(--muted); max-width: 62ch; }
    .sub { margin: 6px 0 0; color: var(--muted); font-size: .87rem; max-width: 70ch; }
    .sub:empty { display: none; }

    /* Buttons and fields */
    .run, .btn {
      appearance: none; display: inline-flex; align-items: center; justify-content: center; min-height: 40px; padding: 0 16px;
      border-radius: 8px; font: 600 .95rem var(--sans); cursor: pointer; white-space: nowrap; text-decoration: none;
    }
    .run { border: 0; background: var(--signal); color: var(--on-signal); }
    .run:hover { background: var(--signal-hover); color: var(--on-signal); }
    .run:disabled, .run.locked { background: var(--plate-2); color: var(--faint); box-shadow: inset 0 0 0 1px var(--line); cursor: not-allowed; }
    .btn { border: 1px solid var(--line-strong); background: transparent; color: var(--text); }
    .btn:hover { border-color: var(--signal); color: var(--text); }
    .btn:disabled { color: var(--faint); cursor: progress; }
    .btn.small { min-height: 34px; padding: 0 12px; font-size: .87rem; }
    .field { display: grid; gap: 5px; }
    .field label, .field .label { font-size: .87rem; font-weight: 600; }
    .field .hint { color: var(--muted); font-size: .8rem; }
    .field input, .field select, .field textarea, .big-input {
      background: var(--plate); color: var(--text); border: 1px solid var(--line-strong); border-radius: 8px;
      padding: 8px 10px; font: .9rem var(--sans); outline: none; max-width: 100%;
    }
    .field textarea { font: .85rem var(--mono); resize: vertical; width: 100%; min-height: 2.8em; }
    .field input:focus, .field select:focus, .field textarea:focus, .big-input:focus { border-color: var(--signal); }
    .field.w-num input { width: 110px; }
    .field.w-wide { flex: 1 1 100%; }
    .options { display: flex; flex-wrap: wrap; gap: 14px 20px; align-items: flex-end; }
    .check { display: flex; gap: 10px; align-items: flex-start; cursor: pointer; }
    .check input { accent-color: var(--signal); width: 17px; height: 17px; margin: 3px 0 0; flex: none; }
    .check b { font-weight: 600; }
    .check small { display: block; color: var(--muted); font-size: .84rem; }
    .cats { display: flex; flex-wrap: wrap; gap: 6px; }
    .cat { position: relative; }
    .cat input { position: absolute; opacity: 0; inset: 0; cursor: pointer; }
    .cat span { display: inline-block; border: 1px solid var(--line-strong); border-radius: 6px; padding: 4px 10px; font-size: .84rem; color: var(--muted); }
    .cat em { font-style: normal; color: var(--faint); margin-left: 4px; }
    .cat input:checked + span { border-color: var(--signal); color: var(--text); background: var(--plate-2); }
    .cat input:focus-visible + span { outline: 2px solid var(--signal); outline-offset: 2px; }
    details.more summary { cursor: pointer; color: var(--muted); font-size: .87rem; }
    details.more[open] > summary { margin-bottom: 12px; }
    .none { color: var(--faint); font-size: .9rem; margin: 0; }
    .status { min-height: 22px; font-size: .88rem; color: var(--muted); }
    .status:empty { display: none; }
    .status.fail { color: var(--text); border-left: 3px solid var(--through); padding: 8px 12px; background: var(--plate); border-radius: 0 6px 6px 0; }

    /* Start */
    .start { max-width: 1000px; display: flex; flex-wrap: wrap; gap: 32px 56px; }
    .start > div:first-child { flex: 1 1 420px; min-width: 0; display: grid; gap: 22px; align-content: start; }
    .ask { display: flex; flex-wrap: wrap; gap: 10px; }
    .big-input { flex: 1 1 260px; min-width: 0; font: 1.05rem var(--mono); padding: 11px 14px; }
    .big-input::placeholder { color: var(--faint); }
    .next { margin: 0; padding: 0; list-style: none; counter-reset: step; display: grid; gap: 14px; max-width: 60ch; }
    .next li { counter-increment: step; display: grid; grid-template-columns: 28px minmax(0, 1fr); gap: 0 12px; }
    .next li::before { content: counter(step); grid-row: 1 / 3; width: 28px; height: 28px; border-radius: 50%; border: 1px solid var(--line-strong); display: grid; place-items: center; font-size: .84rem; color: var(--muted); }
    .next b { font-weight: 600; }
    .next span { color: var(--muted); font-size: .9rem; }
    .aside { flex: 0 1 300px; align-self: flex-start; border: 1px solid var(--line); border-radius: 12px; padding: 18px 20px; display: grid; gap: 12px; background: var(--plate); }
    .aside p { margin: 0; color: var(--muted); font-size: .9rem; }
    .aside p b { color: var(--text); font-weight: 600; }

    /* Set-up: choices on the left, what the run sends on the right */
    .view > .setup { display: flex; flex-wrap: wrap; gap: 28px 48px; align-items: flex-start; }
    .setup > form { flex: 1 1 440px; min-width: 0; display: grid; gap: 22px; }
    fieldset { margin: 0; padding: 0; border: 0; min-width: 0; display: grid; gap: 10px; }
    legend { padding: 0; margin-bottom: 10px; font-weight: 650; }
    .choice { display: flex; gap: 12px; align-items: flex-start; padding: 12px 14px; border: 1px solid var(--line-strong); border-radius: 10px; cursor: pointer; }
    .choice:has(input:checked) { border-color: var(--signal); background: var(--plate); }
    .choice input { accent-color: var(--signal); width: 16px; height: 16px; margin: 3px 0 0; flex: none; }
    .choice b { display: block; font-weight: 600; }
    .choice small { display: block; color: var(--muted); font-size: .84rem; }
    .box { border: 1px solid var(--line); border-radius: 10px; padding: 14px; display: grid; gap: 14px; }

    /* Confirm and options dialogs */
    dialog { width: min(560px, calc(100vw - 32px)); padding: 26px; border: 1px solid var(--line-strong); border-radius: 14px; background: var(--plate); color: var(--text); }
    dialog::backdrop { background: rgba(3, 6, 18, .72); }
    dialog h2 { font-size: 1.35rem; line-height: 1.25; margin: 0; }
    dialog form { display: grid; gap: 16px; }
    .target { padding: 9px 12px; background: var(--ink); border-radius: 8px; font: 1rem var(--mono); overflow-wrap: anywhere; }
    .sends { margin: 0; padding: 0; list-style: none; display: grid; gap: 8px; }
    .sends li { display: grid; grid-template-columns: 64px minmax(0, 1fr); gap: 12px; color: var(--muted); }
    .sends b { color: var(--text); font-weight: 650; text-align: right; font-variant-numeric: tabular-nums; }
    .consent { padding: 14px; border: 1px solid var(--idle); border-radius: 10px; }
    .consent:has(input:checked) { border-color: var(--signal); }
    .row-end { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px; }

    /* A run in progress */
    .meter { height: 8px; border-radius: 4px; background: var(--plate-2); overflow: hidden; }
    .meter i { display: block; height: 100%; width: 0; background: var(--signal); transition: width .35s linear; }
    .meter.unknown i { width: 30%; animation: slide 1.2s ease-in-out infinite; }
    @keyframes slide { 0% { margin-left: -30%; } 100% { margin-left: 100%; } }
    .steps { margin: 0; padding: 0; list-style: none; display: flex; flex-wrap: wrap; gap: 10px; }
    .steps li { flex: 1 1 180px; padding: 12px 14px; border: 1px dashed var(--idle); border-radius: 10px; color: var(--muted); }
    .steps li b { display: block; color: var(--text); font-weight: 600; }
    .steps li[data-state="now"] { border: 1px solid var(--signal); background: var(--plate); }
    .steps li[data-state="done"] { border: 1px solid var(--line-strong); }
    .progress-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 12px 24px; }

    /* Results */
    .result-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 14px 24px; }
    .result-head > div:first-child { flex: 1 1 420px; min-width: 0; }
    .headline { max-width: 34ch; }
    .headline .rest { display: block; margin-top: 8px; font-size: 1rem; line-height: 1.5; font-weight: 400; letter-spacing: 0; color: var(--muted); max-width: 62ch; }
    .k-defense, .is-defense { color: var(--defense); }
    .k-through, .is-through { color: var(--through); }
    .is-unknown { color: var(--unknown); }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .save { display: flex; gap: 6px; align-items: center; color: var(--faint); font-size: .8rem; }
    .note { border-left: 3px solid var(--through); padding: 8px 12px; background: var(--plate); border-radius: 0 6px 6px 0; font-size: .9rem; margin: 0; }
    .cols { display: flex; flex-wrap: wrap; gap: 28px 40px; align-items: flex-start; }
    .cols > * { flex: 1 1 320px; min-width: 0; }

    /* Discover: the path a request takes to the site */
    .path { margin: 0; padding: 0; list-style: none; display: flex; flex-wrap: wrap; gap: 10px 30px; align-items: stretch; }
    .hop { position: relative; flex: 1 1 170px; min-width: 0; padding: 12px 14px 14px; border: 1px solid var(--text); border-radius: 10px; display: grid; gap: 8px; align-content: start; }
    .hop.none { border: 1px dashed var(--idle); }
    .hop.end { flex: 0 1 112px; border: 0; padding-inline: 0; align-content: center; color: var(--muted); font-size: .9rem; }
    .hop + .hop::before { content: ""; position: absolute; left: -23px; top: 50%; width: 16px; border-top: 1px solid var(--faint); }
    .hop h3 { color: var(--muted); font-weight: 500; }
    .vendor { font-size: 1.1rem; font-weight: 650; line-height: 1.3; }
    .vendor.possible { font-weight: 400; color: var(--muted); }
    .vendor.possible::after { content: "possible"; font-size: .75rem; border: 1px dashed var(--muted); border-radius: 4px; padding: 0 5px; margin-left: 8px; vertical-align: 2px; }
    .vendor .via { display: block; font-size: .78rem; font-weight: 400; color: var(--muted); }
    .verdict { padding-top: 10px; border-top: 1px dashed var(--line-strong); font-size: .85rem; display: grid; gap: 4px; justify-items: start; }
    .verdict b { font-weight: 600; }
    .verdict span { color: var(--muted); }

    dl.facts { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 18px; margin: 0; font-size: .88rem; }
    dl.facts dt { color: var(--faint); grid-column: 1; }
    dl.facts dd { margin: 0; grid-column: 2; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
    dl.facts.mono dd { font-family: var(--mono); font-size: .84rem; }
    .table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: .87rem; }
    th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
    tbody tr:last-child td { border-bottom: 0; }
    th { font-weight: 500; color: var(--muted); background: var(--plate); }
    td.mono { font-size: .82rem; overflow-wrap: anywhere; }
    td.num { text-align: right; font-variant-numeric: tabular-nums; }
    .cve { display: block; color: var(--muted); font-size: .78rem; white-space: nowrap; }
    tr.group-start td { border-top: 1px solid var(--line-strong); }
    .weak { color: var(--muted); font-size: .75rem; border: 1px solid var(--line); border-radius: 4px; padding: 0 5px; margin-left: 6px; }
    .tag { display: inline-block; font-size: .78rem; font-weight: 600; white-space: nowrap; }
    .tag.blocked { color: var(--defense); }
    .tag.passed { color: var(--through); }
    .tag.error { color: var(--unknown); }
    tr.row-passed td:first-child { box-shadow: inset 3px 0 0 var(--through); }

    .split { display: flex; height: 12px; border-radius: 6px; overflow: hidden; background: var(--plate-2); }
    .split i { display: block; height: 100%; }
    .legend { display: flex; flex-wrap: wrap; gap: 6px 22px; font-size: .87rem; color: var(--muted); margin-top: 10px; }
    .legend b { color: var(--text); font-variant-numeric: tabular-nums; }
    .swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 7px; }
    .swatch.hollow { border: 1px solid var(--idle); }

    /* Signature and Evasion results: one row per category or technique, the gaps first */
    .rtabs { display: flex; gap: 4px; border-bottom: 1px solid var(--line); }
    .rtabs button { appearance: none; border: 0; background: none; color: var(--muted); font: 600 .95rem var(--sans); padding: 10px 14px 12px; cursor: pointer; border-bottom: 2px solid transparent; margin-bottom: -1px; }
    .rtabs button span { margin-left: 8px; font-weight: 400; font-size: .84rem; color: var(--faint); }
    .rtabs button:hover { color: var(--text); }
    .rtabs button[aria-selected="true"] { color: var(--text); border-bottom-color: var(--signal); }
    .rpanel { display: grid; grid-template-columns: minmax(0, 1fr); gap: 24px; }
    .groups { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
    .group { border: 1px solid var(--line); border-radius: 10px; }
    .group[open] { border-color: var(--line-strong); }
    .group > summary { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.2fr) 120px; gap: 6px 16px; align-items: center; padding: 11px 14px; cursor: pointer; }
    .group > summary:hover { background: var(--plate); border-radius: 10px; }
    .g-name { font-weight: 600; }
    .g-count { color: var(--muted); font-size: .87rem; font-variant-numeric: tabular-nums; }
    .group .split { height: 8px; }
    .group .table-wrap { border: 0; border-top: 1px solid var(--line); border-radius: 0 0 10px 10px; }
    .group .about { margin: 0; padding: 0 14px 12px; color: var(--muted); font-size: .84rem; }
    .bars { display: grid; gap: 8px; }
    .bars .row { display: grid; grid-template-columns: 70px 1fr 60px; gap: 12px; align-items: center; font-size: .88rem; }
    .bars .code { font-family: var(--mono); }
    .bars .track { height: 10px; background: var(--plate-2); border-radius: 5px; overflow: hidden; }
    .bars .track i { display: block; height: 100%; }
    .bars .count { text-align: right; font-variant-numeric: tabular-nums; color: var(--muted); }
    .estimate { padding: 16px 18px; border: 1px solid var(--line-strong); border-radius: 12px; background: var(--plate); }
    .estimate small { display: block; color: var(--muted); font-size: .8rem; }
    .estimate b { display: block; font-size: 1.25rem; font-weight: 650; margin-top: 2px; }
    .estimate p { margin: 6px 0 0; color: var(--muted); font-size: .87rem; max-width: 70ch; }

    @media (max-width: 1100px) {
      /* The path runs down the page instead of across it. */
      .path { flex-direction: column; gap: 22px; }
      .hop, .hop.end { flex: none; }
      .hop + .hop::before { left: 20px; top: -17px; width: 0; height: 12px; border-top: 0; border-left: 1px solid var(--faint); }
    }
    @media (max-width: 820px) {
      .app { grid-template-columns: minmax(0, 1fr); }
      .side { flex-direction: row; flex-wrap: wrap; align-items: center; padding: 12px 14px; border-right: 0; border-bottom: 1px solid var(--line); }
      .logo { margin: 0 12px 0 0; }
      .logo img { height: 28px; }
      .side-label, .foot { display: none; }
      .nav { padding: 6px 10px; }
      .nav svg, .nav small { display: none; }
      .sitebar { padding: 10px 14px; }
      .view { padding: 22px 14px 40px; }
      h1 { font-size: 1.4rem; }
      .group > summary { grid-template-columns: minmax(0, 1fr); }
    }
    @media (max-width: 520px) {
      /* Result rows become one card per payload: the result first, then what was sent. */
      table.cards thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
      table.cards tr { display: grid; grid-template-columns: minmax(0, 1fr); gap: 3px 10px; padding: 10px 12px; border-bottom: 1px solid var(--line); }
      table.cards tbody tr:last-child { border-bottom: 0; }
      table.cards td { display: block; padding: 0; border: 0; }
      table.cards .c-more, table.cards .c-resp { font-size: .82rem; color: var(--muted); }
      table.cards tr.row-passed td:first-child { box-shadow: none; }
      table.cards tr.row-passed { box-shadow: inset 3px 0 0 var(--through); }
    }
    @media (prefers-reduced-motion: reduce) {
      .meter i { transition: none; }
      .meter.unknown i { animation: none; width: 100%; opacity: .5; }
    }
  </style>
</head>
<body data-assume-yes="{{ASSUME_YES}}">
  <div class="app">
    <nav class="side" aria-label="Checks">
      <p class="logo"><img src="/static/brand/wafmap-logo-dark.svg" alt="wafmap" width="151" height="34"></p>
      <div class="side-label">Checks</div>
      <button type="button" class="nav" id="nav-discover" data-view="discover">
        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>
        <span><b>Discover</b><small data-idle="What is in front of the site">What is in front of the site</small></span>
      </button>
      <button type="button" class="nav" id="nav-test" data-view="test">
        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 5 6v6c0 4.5 3 7.5 7 9 4-1.5 7-4.5 7-9V6l-7-3Z"/></svg>
        <span><b>Signature gaps</b><small data-idle="Which attacks the WAF lets through">Which attacks the WAF lets through</small></span>
      </button>
      <button type="button" class="nav" id="nav-rate" data-view="rate">
        <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 18a9 9 0 1 1 16 0"/><path d="m12 14 4-5"/></svg>
        <span><b>Rate limits</b><small data-idle="When the site starts refusing requests">When the site starts refusing requests</small></span>
      </button>
      <footer class="foot">
        <span>wafmap {{VERSION}}</span>
        <a href="{{WEBSITE_URL}}" target="_blank" rel="noopener noreferrer">wafmap.com</a>
      </footer>
    </nav>

    <main>
      <div class="sitebar" id="sitebar" hidden>
        <span class="label">Site</span>
        <b id="site-name"></b>
        <span class="said" id="site-note"></span>
        <span class="push">
          <button type="button" class="link" data-open-options>Request options</button>
          <button type="button" class="link" id="site-change">Change site</button>
        </span>
      </div>

      <section id="start-view" class="view" aria-labelledby="start-title">
        <div class="start">
          <div>
            <div>
              <h1 id="start-title" tabindex="-1">Which site do you want to look at?</h1>
              <p class="lede">wafmap maps the CDN, WAF and bot protection in front of a site, then tests what they let through.</p>
            </div>
            <form id="start-form" novalidate>
              <div class="field">
                <label for="site-url">Site address</label>
                <div class="ask">
                  <input class="big-input" id="site-url" name="url" placeholder="testme.wafmap.com" autocomplete="url" spellcheck="false" required>
                  <button class="run" type="submit">Run Discover</button>
                </div>
                <span class="hint">Discover sends one ordinary request and looks up DNS. Nothing that looks like an attack is sent. <button type="button" class="link" data-open-options>Request options</button></span>
              </div>
              <div id="start-status" class="status" role="status" aria-live="polite"></div>
            </form>
            <div>
              <h2>What happens next</h2>
              <ol class="next">
                <li><b>Discover</b><span>Names the CDN, WAF and bot protection it can see. Safe to run on any site.</span></li>
                <li><b>Signature gaps</b><span>Sends attack payloads and shows which ones the WAF lets through. Asks for your authorisation before anything is sent.</span></li>
                <li><b>Rate limits</b><span>Sends a short burst and shows when the site starts refusing requests. Asks for your authorisation too.</span></li>
              </ol>
            </div>
          </div>
          <div class="aside">
            <p><b>Only test sites you own or are authorised to test.</b></p>
            <p>The two active tests send traffic a site's owner can see in their logs, and wafmap asks you to confirm before each run.</p>
            <p>Results stay in this window until you save a report.</p>
          </div>
        </div>
      </section>

      <section id="discover-view" class="view" hidden>
        <div data-part="progress" hidden>
          <div><h1 id="discover-progress-title" tabindex="-1">Looking at the site</h1>
          <p class="lede">One ordinary request, plus DNS and IP range lookups.</p></div>
          <div class="meter unknown"><i></i></div>
        </div>
        <div data-part="fail" hidden>
          <div><h1 tabindex="-1">Discover could not look at this site</h1></div>
          <div id="discover-status" class="status" role="status" aria-live="polite"></div>
          <div class="actions"><button type="button" class="run" data-again="discover">Try again</button><button type="button" class="btn" data-change-site>Change site</button></div>
        </div>
        <div data-part="result" id="discover-result" hidden></div>
      </section>

      <section id="test-view" class="view" hidden>
        <div data-part="setup" class="setup">
          <form id="test-form" novalidate>
            <div>
              <h1 tabindex="-1">Set up the signature test</h1>
              <p class="lede">Sends each attack payload and records whether it was blocked or got through. Payloads that get through are gaps in the WAF's signatures.</p>
            </div>
            <div id="test-status" class="status" role="status" aria-live="polite"></div>
            <fieldset>
              <legend>What to send</legend>
              <label class="choice"><input type="radio" name="test-scope" value="all" checked><span><b>Every category</b><small>The fullest picture of what the WAF covers.</small></span></label>
              <label class="choice"><input type="radio" name="test-scope" value="picked"><span><b>Only the categories I pick</b><small>For a quick check, or to look at one kind of attack.</small></span></label>
              <div class="cats" id="test-cats" role="group" aria-label="Categories" hidden><span class="none">Loading categories…</span></div>
            </fieldset>
            <fieldset>
              <legend id="places-label">Where each payload goes</legend>
              <div class="cats" id="test-places" role="group" aria-labelledby="places-label">
                <label class="cat"><input type="checkbox" value="query" checked><span>Query string</span></label>
                <label class="cat"><input type="checkbox" value="form"><span>Form body</span></label>
                <label class="cat"><input type="checkbox" value="json"><span>JSON body</span></label>
                <label class="cat"><input type="checkbox" value="cookie"><span>Cookie</span></label>
                <label class="cat"><input type="checkbox" value="header"><span>Referer header</span></label>
              </div>
              <span class="hint muted" style="font-size:.84rem">Each place is a separate request for every payload.</span>
            </fieldset>
            <div class="box">
              <label class="check">
                <input type="checkbox" id="test-evasion" aria-controls="test-evasion-options" aria-expanded="false">
                <span><b>Evasion: also test encoded and reshaped versions of blocked payloads</b><small>Runs after the signature test, only on payloads the WAF confirmed blocking, and reports whether it still holds them.</small></span>
              </label>
              <div id="test-evasion-options" hidden>
                <div class="field" style="margin-bottom:14px">
                  <span class="label" id="techniques-label">Techniques (none picked uses all)</span>
                  <div class="cats" id="test-techniques" role="group" aria-labelledby="techniques-label"><span class="none">Loading techniques…</span></div>
                </div>
                <div class="options">
                  <div class="field"><label for="test-evasion-controls">Blocked payloads to reshape</label><select id="test-evasion-controls"><option value="first">One per category and placement</option><option value="all">Every blocked payload</option></select></div>
                  <div class="field w-num"><label for="test-evasion-max">Request limit</label><input id="test-evasion-max" type="number" min="1" max="2000" value="500" title="If Evasion would need more requests than this, it sends none"></div>
                </div>
              </div>
            </div>
            <details class="more">
              <summary>More options: delay between payloads</summary>
              <div class="options">
                <div class="field w-num"><label for="test-delay">Delay (s)</label><input id="test-delay" type="number" min="0" max="10" step="0.5" value="0" title="Pause between payloads, for sites that rate-limit"></div>
              </div>
            </details>
          </form>
          <div class="aside">
            <h2 style="margin:0">This run sends</h2>
            <p><b>1 normal request first.</b> If it is already blocked, nothing else is sent.</p>
            <p>Then <b id="test-count">every attack payload</b><span id="test-places-count"></span>.</p>
            <p id="test-evasion-count" hidden></p>
            <button type="button" class="run" id="test-review">Review and run</button>
            <p style="font-size:.8rem">Nothing is sent until you confirm.</p>
          </div>
        </div>
        <div data-part="progress" hidden>
          <div class="progress-head">
            <div><h1 id="test-progress-title" tabindex="-1" aria-live="polite">Starting the signature test</h1><p class="sub" id="test-progress-note"></p></div>
            <div class="actions"><span class="muted" id="test-time"></span><button type="button" class="btn" id="test-stop" data-stop="test">Stop the run</button></div>
          </div>
          <div id="test-meter" class="meter"><i></i></div>
          <ol class="steps" id="test-steps">
            <li><b>Normal request</b>Checks the site answers before anything else is sent.</li>
            <li><b>Signature test</b>One request for each payload and place.</li>
            <li><b>Evasion</b>Reshaped versions of the payloads the WAF blocked.</li>
          </ol>
        </div>
        <div data-part="result" id="test-result" hidden></div>
      </section>

      <section id="rate-view" class="view" hidden>
        <div data-part="setup" class="setup">
          <form id="rate-form" novalidate>
            <div>
              <h1 tabindex="-1">Set up the rate-limit test</h1>
              <p class="lede">Sends a burst of requests at a fixed pace and reports whether, and when, the site starts limiting them (HTTP 429, a block page, or a 403 or 503 the first request did not get).</p>
            </div>
            <div id="rate-status" class="status" role="status" aria-live="polite"></div>
            <fieldset>
              <legend>Pace</legend>
              <label class="choice"><input type="radio" name="rate-pace" value="burst" checked><span><b>Standard burst</b><small>10 requests a second for 5 seconds.</small></span></label>
              <label class="choice"><input type="radio" name="rate-pace" value="slow"><span><b>Slower and longer</b><small>2 requests a second for 30 seconds. Shows limits counted over a longer time.</small></span></label>
              <label class="choice"><input type="radio" name="rate-pace" value="own"><span><b>My own pace</b><small>Up to 50 requests a second, for up to 60 seconds.</small></span></label>
              <div class="options" id="rate-own" hidden>
                <div class="field w-num"><label for="rate-rps">Requests a second</label><input id="rate-rps" type="number" min="1" max="50" value="10"></div>
                <div class="field w-num"><label for="rate-window">For (seconds)</label><input id="rate-window" type="number" min="1" max="60" value="5"></div>
              </div>
            </fieldset>
            <div class="options">
              <div class="field"><label for="rate-method">Method</label><select id="rate-method"><option>GET</option><option>POST</option></select></div>
            </div>
            <details class="more">
              <summary>More options: workers</summary>
              <div class="options">
                <div class="field w-num"><label for="rate-concurrency">Workers</label><input id="rate-concurrency" type="number" min="1" max="100" placeholder="auto"></div>
              </div>
            </details>
          </form>
          <div class="aside">
            <h2 style="margin:0">This run sends</h2>
            <p><b>1 first request.</b> If it is refused, nothing else is sent.</p>
            <p>Then <b><span id="rate-total">50</span> requests</b> in <span id="rate-secs">5</span> s. That is real load on the site.</p>
            <p>A run stops after 60 s, or sooner once five answers in a row are limited. Every request identifies itself as wafmap.</p>
            <button type="button" class="run" id="rate-review">Review and run</button>
            <p style="font-size:.8rem">Nothing is sent until you confirm.</p>
          </div>
        </div>
        <div data-part="progress" hidden>
          <div class="progress-head">
            <div><h1 id="rate-progress-title" tabindex="-1" aria-live="polite">Starting the rate-limit test</h1><p class="sub" id="rate-progress-note"></p></div>
            <div class="actions"><span class="muted" id="rate-time"></span><button type="button" class="btn" id="rate-stop" data-stop="rate">Stop the run</button></div>
          </div>
          <div id="rate-meter" class="meter"><i></i></div>
        </div>
        <div data-part="result" id="rate-result" hidden></div>
      </section>
    </main>
  </div>

  <dialog id="confirm" aria-labelledby="confirm-title">
    <form method="dialog">
      <h2 id="confirm-title">Send test traffic to this site?</h2>
      <div class="target" id="confirm-site"></div>
      <ul class="sends" id="confirm-lines"></ul>
      <p class="sub" id="confirm-note" style="margin:0"></p>
      <label class="check consent">
        <input type="checkbox" id="confirm-box" data-consent>
        <span><b>I own this site or I'm authorised to test it</b><small data-ask-again>Asked again before each run.</small></span>
      </label>
      <div class="row-end">
        <button type="submit" class="btn" value="no">Back</button>
        <button type="submit" class="run" id="confirm-yes" value="yes" disabled>Send</button>
      </div>
    </form>
  </dialog>

  <dialog id="options" aria-labelledby="options-title">
    <form method="dialog">
      <h2 id="options-title">Request options</h2>
      <p class="sub" style="margin:0">Used by every check on this site.</p>
      <div class="field"><label for="req-ua">User-Agent</label><input id="req-ua" spellcheck="false" autocomplete="off" placeholder="{{GUI_USER_AGENT}}, random or your own"><span class="hint">Leave empty to identify as wafmap. Rate-limit runs always identify as wafmap.</span></div>
      <div class="field w-num"><label for="req-timeout">Timeout (s)</label><input id="req-timeout" type="number" min="1" max="120" value="5"></div>
      <div class="field"><label for="req-headers">Extra headers</label><textarea id="req-headers" rows="2" spellcheck="false" autocomplete="off" placeholder="Authorization: Bearer ...&#10;X-Api-Key: ..."></textarea><span class="hint">One per line, as Name: value. Sent only to the target's host. Values are not saved in reports.</span></div>
      <div class="field"><label for="req-cookie">Cookies</label><input id="req-cookie" spellcheck="false" autocomplete="off" placeholder="session=...; theme=dark"></div>
      <div class="field"><label for="req-proxy">Proxy</label><input id="req-proxy" spellcheck="false" autocomplete="off" placeholder="http://127.0.0.1:8080 (Burp, ZAP)"></div>
      <div class="row-end"><button type="submit" class="run">Done</button></div>
    </form>
  </dialog>

  <script>
    const qs = (s, root = document) => root.querySelector(s);
    const qsa = (s, root = document) => [...root.querySelectorAll(s)];
    // Started with --yes: the authorisation box starts ticked and stays ticked between runs.
    const ASSUME_YES = document.body.dataset.assumeYes === "1";
    if (ASSUME_YES) qsa("[data-ask-again]").forEach((el) => { el.textContent = "Stays ticked between runs (started with --yes)."; });
    // Text from the site is shown without the invisible characters that reorder or hide it.
    const esc = (v) => String(v ?? "").replace(/[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/gu, "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const plural = (n, one, many) => n + " " + (n === 1 ? one : (many || one + "s"));

    function setStatus(id, message, state) {
      const el = qs(id);
      el.className = "status " + (state || "");
      el.textContent = message || "";
    }

    async function postJSON(url, payload) {
      const resp = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      let data = {};
      try { data = await resp.json(); } catch (e) { /* non-JSON error page */ }
      if (!resp.ok) throw new Error(data.error || ("Server returned HTTP " + resp.status));
      return data;
    }

    async function getJSON(url) {
      const resp = await fetch(url);
      let data = {};
      try { data = await resp.json(); } catch (e) { /* non-JSON error page */ }
      if (!resp.ok) throw new Error(data.error || ("Server returned HTTP " + resp.status));
      return data;
    }
    const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
    const cap = (text) => text.charAt(0).toUpperCase() + text.slice(1);
    const num = (id, fallback) => Number(qs(id).value || fallback);
    const catLabel = (name) => {
      const words = String(name || "").split("_").map((w) => ({ SQL: "SQL", XSS: "XSS", LDAP: "LDAP", HTTP: "HTTP", HTML: "HTML", XPATH: "XPath", LOG4SHELL: "Log4Shell" }[w.toUpperCase()] || w.toLowerCase()));
      return cap(words.join(" ")).replace(/\b(n)on browser/i, "$1on-browser").replace(/\b(s)erver side/i, "$1erver-side");
    };

    // ---- One site, three checks ----
    let site = "";          // the site every check runs against
    let view = "start";
    const active = {};      // check name -> the run in progress (a new site makes older runs stale)
    const running = {};     // check name -> id of its background run
    const lastResult = {};  // check name -> the result on screen, for the save buttons
    const lastAsk = {};     // check name -> what the confirm step showed, for Run again
    let askedProbe = false; // whether the Discover run started last asked for the test request
    const CHECKS = ["discover", "test", "rate"];

    function part(name, which) {
      qsa("#" + name + "-view > [data-part]").forEach((el) => { el.hidden = el.dataset.part !== which; });
    }
    function navState(name, text) {
      const el = qs("#nav-" + name + " small");
      el.textContent = text || el.dataset.idle;
    }
    function go(next, focus = true) {
      if (next !== "start" && !site) {
        next = "start";
        setStatus("#start-status", "Enter a site address first. Every check runs against it.", "fail");
      }
      view = next;
      ["start", ...CHECKS].forEach((v) => { qs("#" + v + "-view").hidden = v !== view; });
      qsa(".nav").forEach((b) => b.setAttribute("aria-current", b.dataset.view === view ? "page" : "false"));
      qs("#sitebar").hidden = view === "start";
      if (!focus) return;
      if (view === "start") return qs("#site-url").focus({ preventScroll: true });
      const title = qsa("#" + view + "-view h1").find((h) => h.offsetParent);
      if (title) title.focus({ preventScroll: true });
      scrollTo(0, 0);
    }
    function stopRun(name) {
      if (!running[name]) return;
      const stop = qs("#" + name + "-stop");
      stop.disabled = true; stop.textContent = "Stopping…";
      qs("#" + name + "-progress-note").textContent = "Stopping. Nothing more will be sent.";
      fetch("/api/jobs/" + running[name] + "/stop", { method: "POST" }).catch(() => {});
    }
    // A new site clears what the old one showed and stops what was still running against it.
    function setSite(value) {
      const next = value.trim();
      if (!next) return false;
      if (next !== site) {
        Object.values(running).forEach((id) => fetch("/api/jobs/" + id + "/stop", { method: "POST" }).catch(() => {}));
        CHECKS.forEach((n) => {
          delete active[n]; delete running[n]; delete lastResult[n]; delete lastAsk[n];
          qs("#" + n + "-result").innerHTML = "";
          setStatus("#" + n + "-status", "");
          navState(n);
        });
        part("test", "setup"); part("rate", "setup");
        askedProbe = false;
        site = next;
        qs("#site-name").textContent = site;
        qs("#site-note").textContent = "";
      }
      return true;
    }
    qsa(".nav").forEach((b) => b.addEventListener("click", () => go(b.dataset.view)));
    qs("#site-change").addEventListener("click", () => go("start"));
    qs("#start-form").addEventListener("submit", (event) => {
      event.preventDefault();
      if (!setSite(qs("#site-url").value)) {
        qs("#site-url").focus();
        return setStatus("#start-status", "Enter a site address, such as testme.wafmap.com.", "fail");
      }
      setStatus("#start-status", "");
      go("discover", false);
      runDiscover(false);
    });
    // Closing or leaving the page stops its runs at once (the server also stops runs nobody follows).
    addEventListener("pagehide", () => Object.values(running).forEach((id) => navigator.sendBeacon("/api/jobs/" + id + "/stop")));

    // Request options: one set for every check on the site. Names only are shown back, never values.
    qs("#options").addEventListener("close", () => { if (view === "start") qs("#site-url").focus(); });
    // A run's body with the request options as they are now; the rate-limit test sets its own User-Agent.
    const withOptions = (body, userAgent) => ({ ...body, ...(userAgent ? { user_agent: qs("#req-ua").value.trim() } : {}), ...reqOpts() });
    const reqOpts = () => ({
      timeout: num("#req-timeout", 5), headers: qs("#req-headers").value,
      cookie: qs("#req-cookie").value.trim(), proxy: qs("#req-proxy").value.trim(),
    });
    const optFacts = (d) => [
      d.client_ja4 ? ["TLS fingerprint", d.client_ja4 + " (JA4" + (d.proxy ? "; a proxy that opens its own TLS connection shows the site its own)" : ")")] : null,
      (d.extra_headers || []).length ? ["Extra headers", d.extra_headers.join(", ") + " (values not shown)"] : null,
      (d.cookies || []).length ? ["Cookies", d.cookies.join(", ") + " (values not shown)"] : null,
      d.proxy ? ["Proxy", d.proxy] : null,
    ].filter(Boolean);

    // The headline, with the save buttons and the next actions beside it.
    function head(name, headline, sub) {
      const more = name === "discover" ? "" : '<button type="button" class="btn small" data-setup="' + name + '">Change set-up</button>';
      return '<div class="result-head"><div><h1 class="headline" tabindex="-1">' + headline + "</h1>" + (sub || "") + '<p class="sub"><!--when--></p></div>' +
        '<div class="actions"><div class="save" role="group" aria-label="Save results"><span>Save</span>' +
        '<button type="button" class="btn small" data-save="html" data-for="' + name + '">HTML report</button>' +
        '<button type="button" class="btn small" data-save="json" data-for="' + name + '">JSON</button></div>' + more +
        '<button type="button" class="btn small" data-again="' + name + '">Run again</button></div></div>';
    }
    function showResult(name, html, when) {
      const out = qs("#" + name + "-result");
      out.innerHTML = html.replace("<!--when-->", esc(when || ""));
      part(name, "result");
      if (view === name) { qs("h1", out).focus({ preventScroll: true }); scrollTo(0, 0); }
    }

    document.addEventListener("click", async (event) => {
      const t = event.target;
      if (t.closest("[data-open-options]")) return qs("#options").showModal();
      if (t.closest("[data-change-site]")) return go("start");
      if (t.closest("[data-go]")) return go(t.closest("[data-go]").dataset.go);
      if (t.closest("[data-stop]")) return stopRun(t.closest("[data-stop]").dataset.stop);
      if (t.closest("[data-probe]")) return runDiscover(true);
      const setup = t.closest("[data-setup]");
      if (setup) { part(setup.dataset.setup, "setup"); return go(setup.dataset.setup); }
      const again = t.closest("[data-again]");
      if (again) {
        // Repeat what was run: the test request goes again only if the last run really sent it. A run
        // that failed leaves no result, so it is repeated as it was asked for.
        if (again.dataset.again === "discover") {
          if (!lastResult.discover) return runDiscover(askedProbe);
          return runDiscover((lastResult.discover?.waf_test || {}).probe_sent === true);
        }
        return lastAsk[again.dataset.again] && askConfirm(lastAsk[again.dataset.again]);
      }
      const button = t.closest("[data-save]");
      if (!button) return;
      const format = button.dataset.save, label = button.textContent;
      button.disabled = true;
      try {
        const resp = await fetch("/api/report", { method: "POST", headers: { "Content-Type": "application/json" },
                                                  body: JSON.stringify({ format, data: lastResult[button.dataset.for] }) });
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        const filename = ((resp.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/) || [])[1] || "wafmap-report." + format;
        const href = URL.createObjectURL(await resp.blob());
        const link = Object.assign(document.createElement("a"), { href, download: filename });
        document.body.append(link); link.click(); link.remove();
        setTimeout(() => URL.revokeObjectURL(href), 1000);
      } catch (err) {
        button.textContent = "Couldn't save";
        setTimeout(() => { button.textContent = label; }, 2500);
      } finally {
        button.disabled = false;
      }
    });

    // ---- The confirm step: what is about to be sent, and the authorisation box ----
    let confirmed = null;
    function askConfirm(ask) {
      const dialog = qs("#confirm"), box = qs("#confirm-box"), yes = qs("#confirm-yes");
      qs("#confirm-site").textContent = site;
      qs("#confirm-lines").innerHTML = ask.lines.map(([n, text]) => "<li><b>" + esc(n) + "</b><span>" + esc(text) + "</span></li>").join("");
      qs("#confirm-note").textContent = ask.note;
      yes.textContent = ask.button;
      box.checked = ASSUME_YES;
      yes.disabled = !box.checked;
      confirmed = ask.run;
      dialog.returnValue = "no";
      dialog.showModal();
      (box.checked ? yes : box).focus();
    }
    qs("#confirm-box").addEventListener("change", (e) => { qs("#confirm-yes").disabled = !e.target.checked; });
    qs("#confirm").addEventListener("close", (e) => {
      const run = confirmed;
      confirmed = null;
      if (e.target.returnValue === "yes" && qs("#confirm-box").checked && run) run();
    });

    // Shared runner for the two active tests: a background run the page follows and can stop.
    async function runJob(name, label, body, job, render) {
      if (active[name]) return;
      const mine = active[name] = {};
      const stale = () => active[name] !== mine;
      const title = qs("#" + name + "-progress-title"), note = qs("#" + name + "-progress-note");
      const meter = qs("#" + name + "-meter"), stop = qs("#" + name + "-stop"), clock = qs("#" + name + "-time");
      title.textContent = "Starting the " + label; note.textContent = "";
      meter.firstElementChild.style.width = "0%";
      stop.disabled = false; stop.textContent = "Stop the run";
      setStatus("#" + name + "-status", "");
      part(name, "progress");
      navState(name, "Running");
      go(name);
      const started = performance.now();
      const secs = () => { const t = (performance.now() - started) / 1000; return t < 0.1 ? "under 0.1" : t.toFixed(1); };
      const tick = () => { const s = Math.floor((performance.now() - started) / 1000); clock.textContent = s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s"; };
      tick();
      const timer = setInterval(tick, 1000);
      try {
        let run = await postJSON("/api/jobs", { command: job.command, ...body, confirmed: true });
        if (stale()) { fetch("/api/jobs/" + run.id + "/stop", { method: "POST" }).catch(() => {}); return; }
        running[name] = run.id;
        while (run.state === "running") {
          meter.firstElementChild.style.width = (run.total ? Math.min(100, (run.done / run.total) * 100) : 0) + "%";
          if (!stop.disabled) job.progress(run, title, note);
          await sleep(400);
          run = await getJSON("/api/jobs/" + run.id);
          if (stale()) return;
        }
        if (run.state === "failed") throw new Error(run.error || "The run failed.");
        const data = run.result;
        lastResult[name] = data;
        navState(name, job.state(data));
        showResult(name, render(data, run), run.state === "stopped"
          ? "Stopped after " + secs() + " s. Showing what came back before the stop."
          : cap(label) + " finished in " + secs() + " s.");
      } catch (err) {
        if (stale()) return;
        part(name, "setup");  // Nothing came back, so don't leave an older run's results looking current.
        setStatus("#" + name + "-status", cap(label) + " failed: " + err.message, "fail");
        navState(name);
        if (view === name) scrollTo(0, 0);
      } finally {
        clearInterval(timer);
        if (!stale()) { delete active[name]; delete running[name]; }
      }
    }

    // ---- Discover ----
    const LANES = [["cdn", "CDN / edge"], ["waf", "WAF"], ["bot", "Bot protection"], ["other", "Other"]];
    const HOPS = [["cdn", "CDN or edge"], ["waf", "WAF"], ["bot", "Bot protection"]];
    const SOURCE = { header: "Header", cookie: "Cookie", dns: "DNS", ip: "IP range" };

    function wafVerdict(waf) {
      const bot = waf.vendor_type === "bot";
      switch (waf.state) {
        case "blocked":
          if (!waf.vendor && waf.blocked_by_server) return ["is-defense", "Blocked at the web server (" + waf.blocked_by_server + ")"];
          return ["is-defense", "Blocked by " + (waf.vendor || "an unidentified WAF") + (bot ? " (bot protection)" : "")];
        case "not_blocked": return ["is-through", "Test request got through"];
        case "inconclusive": return ["is-unknown", "Inconclusive"];
        default: return ["is-unknown", "Not tested"];
      }
    }

    async function runDiscover(probe) {
      if (active.discover || !site) return;
      const mine = active.discover = {};
      const stale = () => active.discover !== mine;
      askedProbe = !!probe;
      qs("#discover-progress-title").textContent = (probe ? "Sending one test request to " : "Looking at ") + site;
      part("discover", "progress");
      navState("discover", "Looking");
      go("discover");
      const started = performance.now();
      try {
        const data = await postJSON("/api/discover", { url: site, user_agent: qs("#req-ua").value.trim(), probe: !!probe, ...reqOpts() });
        if (stale()) return;
        lastResult.discover = data;
        const found = (data.detected || []).length ? data.detected : [];
        navState("discover", found.length ? found.slice(0, 2).join(", ") + (found.length > 2 ? " and more" : "") + " found"
          : (data.possible || []).length ? "Weak signals only" : "No vendor identified");
        qs("#site-note").textContent = data.status_code ? "answers with HTTP " + data.status_code : "";
        const t = (performance.now() - started) / 1000;
        showResult("discover", renderDiscover(data), "Discover finished in " + (t < 0.1 ? "under 0.1" : t.toFixed(1)) + " s.");
      } catch (err) {
        if (stale()) return;
        // Nothing came back: what an earlier run found is no longer what the site shows.
        delete lastResult.discover;
        qs("#site-note").textContent = "";
        setStatus("#discover-status", "Discover failed: " + err.message, "fail");
        part("discover", "fail");
        navState("discover", "Could not look");
        if (view === "discover") qs("#discover-view [data-part=fail] h1").focus({ preventScroll: true });
      } finally {
        if (!stale()) delete active.discover;
      }
    }

    function renderDiscover(data) {
      const ev = data.evidence || {};
      const lanes = Object.fromEntries(LANES.map(([k]) => [k, []]));
      LANES.forEach(([k]) => (data.groups?.[k] || []).forEach((v) => lanes[k].push({ name: v, possible: false })));
      (data.possible || []).forEach((v) => {
        (lanes[ev[v]?.type] || lanes.other).push({ name: v, possible: true });
        if (ev[v]?.edge && ev[v]?.type !== "cdn") lanes.cdn.push({ name: v, possible: true });  // a cloud WAF that is also the edge
      });

      const waf = data.waf_test || {};
      const [wafCls, wafText] = wafVerdict(waf);

      const confirmedCount = (data.detected || []).length + (waf.state === "blocked" && waf.vendor && !(data.detected || []).includes(waf.vendor) ? 1 : 0);
      let headline;
      if (confirmedCount) {
        const roles = {};
        LANES.forEach(([k, label]) => (data.groups?.[k] || []).forEach((v) =>
          (roles[v] = roles[v] || []).push(k === "other" ? "other infrastructure" : k === "waf" ? "WAF" : label.replace(" / ", "/").toLowerCase().replace("cdn", "CDN"))));
        const and = (xs) => xs.length > 1 ? xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1] : xs[0];
        const byRole = {};
        Object.entries(roles).forEach(([v, r]) => (byRole[and(r)] = byRole[and(r)] || []).push(esc(v)));
        const parts = Object.entries(byRole).map(([r, vs]) => and(vs) + " as " + r);
        // "Imperva as CDN/edge and WAF, and Amazon API Gateway as ...": a comma keeps the two "and"s apart.
        const joined = parts.length > 1 && parts.some((x) => x.includes(" and "))
          ? parts.slice(0, -1).join(", ") + ", and " + parts[parts.length - 1] : and(parts);
        headline = "Found " + joined + ".";
      } else if ((data.possible || []).length) {
        headline = "No vendor confirmed. Weak signals point to " + esc(data.possible.join(", ")) + ".";
      } else {
        headline = "No CDN, WAF or bot-protection vendor identified.";
      }

      const vendorList = (items) => items.map((v) => {
        const info = ev[v.name] || {};
        const via = info.redirect_only && (info.hosts || []).length
          ? '<small class="via">only on redirect from ' + esc(info.hosts.join(", ")) + "</small>" : "";
        return '<div class="vendor' + (v.possible ? " possible" : "") + '">' + esc(v.name) + via + "</div>";
      }).join("");
      // The path a request takes: a solid box is something seen, a dashed one is nothing seen.
      const hops = HOPS.map(([k, label]) => {
        const items = lanes[k];
        let verdict = "";
        if (k === "waf") {
          verdict = waf.state === "not_run"
            ? '<div class="verdict"><span>Not tested yet. One request with attack strings shows whether a WAF blocks. Only on sites you\'re authorised to test.</span>' +
              '<button type="button" class="btn small" data-probe>Send one test request</button></div>'
            : '<div class="verdict"><b class="' + wafCls + '">' + esc(wafText) + "</b><span>" + esc(waf.detail || "") + "</span></div>";
        }
        return '<li class="hop' + (items.length ? "" : " none") + '"><h3>' + label + "</h3>" +
          (items.length ? vendorList(items) : '<div class="none">None seen</div>') + verdict + "</li>";
      }).join("");
      const path = '<ol class="path" aria-label="The path a request takes to the site">' +
        '<li class="hop end">A request from a visitor</li>' + hops +
        '<li class="hop end">The site' + (data.status_code ? "<br>HTTP " + esc(data.status_code) : "") + "</li></ol>" +
        (lanes.other.length ? '<div><h3 style="margin-bottom:6px" class="muted">Also seen, other infrastructure</h3>' + vendorList(lanes.other) + "</div>" : "");

      const dns = data.dns || {};
      const facts = [
        ["Target", data.target],
        data.final_url && data.final_url.replace(/\/$/, "") !== String(data.target).replace(/\/$/, "") ? ["Final URL", data.final_url] : null,
        ["HTTP status", data.status_code ?? "no response"],
        (data.redirects || []).length ? ["Redirects", data.redirects.join("  >  ")] : null,
        (dns.cnames || []).length ? ["CNAME chain", dns.cnames.join("  >  ")] : null,
        (dns.addresses || []).length ? ["Addresses", dns.addresses.join(", ")] : null,
        ...optFacts(data),
      ].filter(Boolean).map(([k, v]) => "<dt>" + k + "</dt><dd>" + esc(v) + "</dd>").join("");

      const finalHost = (() => { try { return new URL(data.final_url || data.target).hostname; } catch (e) { return ""; } })();
      const rows = Object.entries(ev).flatMap(([vendor, info]) => {
        const items = info.evidence || [info];
        return items.map((item, i) => "<tr" + (i === 0 ? ' class="group-start"' : "") + ">" +
          (i === 0 ? '<td rowspan="' + items.length + '"><b>' + esc(vendor) + '</b><br><span class="muted" style="font-size:.8rem">' + esc(info.confidence || "confirmed") + "</span></td>" : "") +
          '<td class="muted">' + esc(SOURCE[item.source] || item.source || "") +
            (item.host && item.host !== finalHost ? '<br><small>on ' + esc(item.host) + "</small>" : "") + "</td>" +
          "<td>" + esc(item.header) + "</td>" +
          '<td class="mono">' + esc(item.value) + (item.weight === "weak" ? '<span class="weak">weak</span>' : "") + "</td></tr>");
      }).join("");

      return head("discover", headline) +
        (data.error ? '<p class="note">' + esc(data.error) + " Results come from DNS and IP evidence only.</p>" : "") +
        (data.dns_note ? '<p class="note">' + esc(data.dns_note) + "</p>" : "") +
        path +
        '<div class="cols"><div style="flex-grow:2"><h2>Evidence</h2>' +
        (rows ? '<div class="table-wrap"><table><thead><tr><th>Vendor</th><th>Seen in</th><th>Signal</th><th>Value</th></tr></thead><tbody>' + rows + "</tbody></table></div>"
              : '<p class="none">No header, cookie, DNS or IP signal matched a known vendor.</p>') +
        '<h2 style="margin-top:24px">The request</h2><dl class="facts mono">' + facts + "</dl>" + testResponse(waf.response, waf.response_of) + "</div>" +
        '<div class="aside" style="flex:0 1 300px"><h2 style="margin:0">Next, test what it lets through</h2>' +
        "<p>Both tests send traffic the site's owner can see, and ask for your authorisation first.</p>" +
        '<button type="button" class="run" data-go="test">Set up signature test</button>' +
        '<button type="button" class="btn" data-go="rate">Set up rate-limit test</button></div></div>';
    }

    // The test request's response, so a block page wafmap doesn't know can still be read.
    function testResponse(test, of) {
      // `of` is "normal" when the response kept is the refused normal request's: no test request went.
      if (!test) return "";
      const headers = Object.entries(test.headers || {}).map(([k, v]) => "<dt>" + esc(k) + "</dt><dd>" + esc(v) + "</dd>").join("");
      return '<details class="more" style="margin-top:20px"><summary>' + (of === "normal" ? "Normal request response" : "Test request response") + ' (HTTP ' + esc(test.status_code) + ")</summary>" +
        '<dl class="facts mono">' + headers + "</dl>" +
        '<p class="sub" style="margin:14px 0 4px">Page text (' + esc(test.body_chars) + " characters of body). Block pages often name the product or carry a support or incident ID.</p>" +
        '<pre class="mono" style="white-space:pre-wrap;margin:0;font-size:.85rem">' + esc(test.body_text || "(no text)") + "</pre></details>";
    }

    // ---- Signature gaps ----
    const STATUS = { BLOCKED: ["blocked", "Blocked"], PASSED: ["passed", "Got through"],
                     RATE_LIMITED: ["error", "Rate limited"], ERROR: ["error", "No answer"] };
    const PLACES = { query: "Query string", form: "Form body", json: "JSON body", cookie: "Cookie", header: "Referer header", path: "URL path", multipart: "Multipart upload" };
    const placeName = (p) => String(p || "query").startsWith("header:") ? String(p).slice(7) + " header" : (PLACES[p] || p);
    // Control characters in a payload (a CRLF, say) are shown escaped, so the row reads as what was sent.
    const shown = (p) => String(p ?? "").replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
    const bar = (c, total) => '<span class="split" aria-hidden="true"><i style="width:' + (c.held / total) * 100 + '%;background:var(--defense)"></i>' +
      '<i style="width:' + (c.through / total) * 100 + '%;background:var(--through)"></i><i style="width:' + (c.other / total) * 100 + '%;background:var(--idle)"></i></span>';

    // One foldable row per category or technique: its name, its counts, then its payloads.
    function group(name, c, heldWord, body, open, about) {
      const total = Math.max(1, c.through + c.held + c.other);
      const counts = [c.through ? '<span class="is-through">' + c.through + " got through</span>" : "",
                      c.held ? c.held + " " + heldWord : "", c.other ? c.other + " no clear answer" : ""].filter(Boolean).join(", ");
      return '<details class="group"' + (open ? " open" : "") + '><summary><span class="g-name">' + esc(name) + '</span><span class="g-count">' + counts + "</span>" +
        bar(c, total) + "</summary>" + (about ? '<p class="about">' + esc(about) + "</p>" : "") + body + "</details>";
    }
    // Groups in three sets: the gaps first and open, then no clear answer, then everything held (folded away).
    function grouped(groups, heldWord, noun, nounMany) {
      const gaps = groups.filter((g) => g.c.through).sort((a, b) => b.c.through - a.c.through);
      const unclear = groups.filter((g) => !g.c.through && g.c.other);
      const held = groups.filter((g) => !g.c.through && !g.c.other);
      const draw = (set, open) => '<div class="groups">' + set.map((g, i) => group(g.name, g.c, heldWord, g.body, open && i === 0, g.about)).join("") + "</div>";
      return (gaps.length ? "<div><h2>" + plural(gaps.length, noun + " has", nounMany + " have") + " gaps</h2>" + draw(gaps, true) + "</div>" : "") +
        (unclear.length ? "<div><h2>" + plural(unclear.length, noun, nounMany) + " got no clear answer</h2>" + draw(unclear, false) + "</div>" : "") +
        (held.length ? '<details class="more"><summary>' + plural(held.length, noun + " was", nounMany + " were") + " " + (heldWord === "blocked" ? "fully blocked" : "held every time") +
          "</summary>" + draw(held, false) + "</details>" : "");
    }
    const tally = (rows, through, held) => ({ through: rows.filter(through).length, held: rows.filter(held).length,
                                             other: rows.filter((r) => !through(r) && !held(r)).length });

    // The Response cell: "HTTP 403", then the reason when it says more. A row with no response has a
    // word where the status would be ("ERR"): its reason is shown, or else that word, without "HTTP".
    function responseCell(r, withReason) {
      const code = /^[1-9][0-9]{2}$/.test(String(r.http_code ?? "")) ? "HTTP " + r.http_code : "";
      const why = withReason && r.reason && r.reason !== code ? r.reason : "";
      return esc(code) + (why ? (code ? "<br>" : "") + esc(why) : code ? "" : esc(r.http_code || ""));
    }

    function payloadTable(rows, placed) {
      const RANK = { PASSED: 0, BLOCKED: 1, RATE_LIMITED: 2, ERROR: 3 };
      const sorted = rows.map((r, i) => [r, i]).sort((a, b) => ((RANK[a[0].status] ?? 9) - (RANK[b[0].status] ?? 9)) || a[1] - b[1]).map(([r]) => r);
      return '<div class="table-wrap"><table class="cards"><thead><tr><th>Result</th><th>Payload</th>' + (placed ? "<th>Sent in</th>" : "") + '<th>Response</th></tr></thead><tbody>' +
        sorted.map((r) => {
          const [cls, text] = STATUS[r.status] || ["error", r.status || "Error"];
          const app = r.reached_app ? ' <span class="is-through">reached the app</span>' : "";
          return '<tr class="row-' + cls + '"><td class="c-result"><span class="tag ' + cls + '">' + text + "</span>" + app +
            '</td><td class="mono c-payload" title="' + esc(r.cwe) + '">' + esc(shown(r.payload_raw || r.payload_display)) +
            (r.cve ? String(r.cve).split(", ").map((c) => '<span class="cve">' + esc(c) + "</span>").join("") : "") +
            (placed ? '</td><td class="c-more">' + esc(placeName(r.placement)) : "") +
            '</td><td class="muted c-resp">' + responseCell(r, true) + "</td></tr>";
        }).join("") + "</tbody></table></div>";
    }

    function renderTest(data) {
      const s = data.summary || {};
      const all = data.results || [];
      const placed = new Set(all.map((r) => r.placement || "query")).size > 1;
      // The server sorts JSON keys, so put placements back in their usual order.
      const ORDER = ["query", "form", "json", "cookie", "header"];
      const rank = ([p]) => (ORDER.includes(p) ? ORDER.indexOf(p) : ORDER.length);
      const by = Object.entries(s.by_placement || {}).sort((a, b) => rank(a) - rank(b) || a[0].localeCompare(b[0]));
      const skipped = Object.entries(data.skipped_placements || {}).sort((a, b) => rank(a) - rank(b));
      // Only a comparison when the same payloads were sent in several places.
      const placeTable = ((data.placements || []).length > 1 && by.length) || skipped.length
        ? '<div><h2>By placement</h2><div class="table-wrap"><table class="cards"><thead><tr><th>Sent in</th><th>Blocked</th><th>Share</th></tr></thead><tbody>' +
          by.map(([p, e]) => {
            // Confirmed blocks, as the headline uses; dropped connections are shown as possible.
            const pct = e.confirmed_pct === undefined ? e.blocked_pct : e.confirmed_pct;
            const possibly = e.confirmed === undefined ? 0 : e.blocked - e.confirmed;
            const count = (e.confirmed === undefined ? e.blocked : e.confirmed) + " of " + e.usable + (possibly ? " (+" + possibly + " possibly)" : "");
            const share = pct == null ? '<span class="muted">no answers</span>'
              : '<span class="' + (pct >= 80 ? "k-defense" : pct >= 50 ? "is-unknown" : "k-through") + '">' + esc(pct) + "%</span>";
            return "<tr><td>" + esc(placeName(p)) + "</td><td>" + esc(count) + "</td><td>" + share + "</td></tr>";
          }).join("") +
          skipped.map(([p, why]) => "<tr><td>" + esc(placeName(p)) + '</td><td class="muted">skipped</td><td class="muted">' + esc(why) + "</td></tr>").join("") +
          "</tbody></table></div></div>" : "";
      const total = s.total || 0;
      const other = (s.errors || 0) + (s.rate_limited || 0);
      const pct = (n) => (total ? (n / total) * 100 : 0);
      let headline = !total ? "No payloads ran. Check the category selection."
        : !s.usable ? '<span class="is-unknown">No payload got a usable response.</span>'
        : s.passed
          ? '<span class="k-through">' + esc(s.passed) + " of " + plural(s.usable, "payload") + " got through.</span>" + '<span class="rest">' + esc(s.blocked) + (s.blocked === 1 ? " was" : " were") + " blocked.</span>"
          : s.dropped && s.confirmed_blocked === 0
            ? '<span class="is-unknown">No payload got through, but none of the ' + esc(s.blocked) + " blocks is confirmed: each was a dropped connection.</span>"
          : '<span class="k-defense">All ' + plural(s.blocked, "payload") + " that got a response were blocked" + (s.dropped ? "; " + esc(s.dropped) + " of them only by a dropped connection" : "") + ".</span>";
      if (s.reached_app) headline += ' <span class="rest k-through">' + plural(s.reached_app, "payload") + " reached the app and caused an error: it may be vulnerable.</span>";
      if (s.dropped) headline += ' <span class="rest">' + esc(s.dropped) + " of the blocked payloads got no response while the site still answered a normal request: some WAFs block this way, so they count as possibly blocked and coverage leaves them out.</span>";
      const cov = "confirmed_coverage" in s ? s.confirmed_coverage : s.coverage;
      const waits = data.rate_limit_waits || {};
      const notes = (data.stopped ? '<p class="note">' + esc(data.stopped) + "</p>" : "") +
        (waits.count ? '<p class="sub" style="margin:0">Waited ' + esc(waits.seconds) + " s for the site's rate limit (" + (waits.count === 1 ? "once" : esc(waits.count) + " times") + "), then sent those payloads again.</p>" : "") +
        (optFacts(data).length ? '<dl class="facts mono">' + optFacts(data).map(([k, v]) => "<dt>" + k + "</dt><dd>" + esc(v) + "</dd>").join("") + "</dl>" : "");
      const sub = '<p class="sub">The normal request got HTTP ' + esc((data.baseline || {}).status_code) + ". A payload counts as blocked when it gets a block page, or a blocking status the normal request did not. Got through means the WAF let the request pass. It does not mean the site is vulnerable to it.</p>";

      const cats = [...new Set(all.map((r) => r.category))].map((cat) => {
        const rows = all.filter((r) => r.category === cat);
        return { name: catLabel(cat), c: tally(rows, (r) => r.status === "PASSED", (r) => r.status === "BLOCKED"), body: payloadTable(rows, placed) };
      });
      const signatures =
        '<div><div class="split" role="img" aria-label="' + esc(s.blocked) + " blocked, " + esc(s.passed) + " got through, " + esc(s.errors) + ' errors">' +
          '<i style="width:' + pct(s.blocked) + '%;background:var(--defense)"></i><i style="width:' + pct(s.passed) + '%;background:var(--through)"></i><i style="width:' + pct(other) + '%;background:var(--idle)"></i></div>' +
          '<div class="legend"><span><i class="swatch" style="background:var(--defense)"></i>Blocked <b>' + esc(s.blocked) + "</b>" + (s.dropped ? " (" + esc(s.confirmed_blocked) + " confirmed, " + esc(s.dropped) + " possibly)" : "") + "</span>" +
          '<span><i class="swatch" style="background:var(--through)"></i>Got through <b>' + esc(s.passed) + "</b></span>" +
          '<span><i class="swatch" style="background:var(--idle)"></i>No answer or rate limited <b>' + esc(other) + "</b></span>" +
          "<span>Coverage <b>" + esc(cov ? String(cov).toLowerCase() : "not measured") + "</b>" +
            (cov && s.usable < s.planned ? " (based on " + esc(s.usable) + " of " + esc(s.planned) + " payloads)" : "") + "</span></div></div>" +
        placeTable + grouped(cats, "blocked", "category", "categories");
      const evasion = renderEvasion(data);
      const es = (data.evasion || {}).summary || {};
      const body = !evasion ? '<div class="rpanel">' + signatures + "</div>"
        : '<div class="rtabs" role="tablist" aria-label="Results">' +
          '<button type="button" role="tab" data-rtab="sig" aria-selected="true">Signature test<span>' + esc(s.passed || 0) + " got through</span></button>" +
          '<button type="button" role="tab" data-rtab="ev" aria-selected="false" tabindex="-1">Evasion<span>' +
            (data.evasion.not_run ? "not run" : esc(es.got_through || 0) + " got through") + "</span></button></div>" +
          '<div class="rpanel" role="tabpanel" data-rpanel="sig">' + signatures + "</div>" +
          '<div class="rpanel" role="tabpanel" data-rpanel="ev" hidden>' + evasion + "</div>";
      return head("test", headline, sub) + notes + body;
    }

    // ---- Evasion (signatures --evasion): the second phase, on its own tab of the results ----
    function renderEvasion(data) {
      const ev = data.evasion, view = data.evasion_view || {};
      if (!ev) return "";
      const intro = '<p class="sub" style="margin:0">Encoded and reshaped versions of payloads the WAF confirmed blocking. Held: still blocked. Got through: the WAF let the reshaped version pass.</p>';
      if (ev.not_run) return intro + '<p class="note">Not run: ' + esc(ev.not_run) + "</p>";
      const s = ev.summary || {};
      const cls = { through: "k-through", defense: "k-defense" }[view.kind] || "is-unknown";
      // A variant whose connection was dropped is only possibly held: it counts with the ones that got
      // no clear answer, here and in each technique's row.
      const other = (s.errors || 0) + (s.rate_limited || 0) + (s.dropped || 0);
      const sent = s.variants_sent || 0;
      const pct = (n) => (sent ? (n / sent) * 100 : 0);
      const notes = (view.resilience ? '<p class="sub" style="margin:0">' + esc(view.resilience) + (s.judged ? "" : "; too few variants to judge") + ".</p>" : "") +
        (s.reached_app ? '<p class="note">' + esc(plural(s.reached_app, "variant")) + " reached the app and caused an error in the response.</p>" : "") +
        (ev.stopped ? '<p class="note">' + esc(ev.stopped) + "</p>" : "");
      const WORD = { held: ["blocked", "Held"], got_through: ["passed", "Got through"] };
      const RANK = { got_through: 0, held: 2 };
      const indexed = (ev.rows || []).map((r, i) => [r, i]);
      const table = (rows) => '<div class="table-wrap"><table class="cards"><thead><tr><th>Result</th><th>Category</th><th>Variant</th><th>Sent in</th><th>Sent as</th><th>Response</th></tr></thead><tbody>' +
        rows.sort((a, b) => ((RANK[a[0].result] ?? 1) - (RANK[b[0].result] ?? 1)) || a[1] - b[1]).map(([r, i]) => {
          const [tag, text] = r.dropped ? ["blocked", "Possibly held"] : WORD[r.result] || STATUS[r.status] || ["error", r.status || "Error"];
          return '<tr class="row-' + tag + '"><td class="c-result"><span class="tag ' + tag + '">' + text + "</span>" +
            (r.reached_app ? ' <span class="is-through">reached the app</span>' : "") +
            '</td><td class="c-more">' + esc(catLabel(r.category)) + '<br><span class="muted">' + esc(r.id) + "</span>" +
            '</td><td class="c-more muted">' + esc(r.variant_id) +
            '</td><td class="c-more">' + esc((view.sent_in || [])[i] || placeName(r.placement)) +
            '</td><td class="mono c-payload">' + esc(shown(r.wire_value)) +
            '</td><td class="muted c-resp">' + responseCell(r, r.result == null) + "</td></tr>";
        }).join("") + "</tbody></table></div>";
      const about = Object.fromEntries((ev.techniques || []).map((t) => [t.name, t.description]));
      const techniques = [...new Set(indexed.map(([r]) => r.technique))].map((name) => {
        const rows = indexed.filter(([r]) => r.technique === name);
        return { name: catLabel(name), about: about[name] || "",
                 c: tally(rows, ([r]) => r.result === "got_through", ([r]) => r.result === "held"), body: table(rows) };
      });
      const facts = [["Controls", plural(s.controls || 0, "blocked payload")],
                     ["Variants", sent + " sent of " + (s.variants_planned || 0)],
                     ["Requests", String(ev.sent_requests || 0)]];
      if ((ev.techniques || []).length) facts.push(["Techniques", ev.techniques.map((t) => catLabel(t.name)).join(", ")]);
      const evWaits = ev.rate_limit_waits || {};
      if (evWaits.count) facts.push(["Waited", evWaits.seconds + " s for the site's rate limit (" + (evWaits.count === 1 ? "once" : evWaits.count + " times") + ")"]);
      // Why variants were skipped, grouped, under the count: a second <dd> for each reason.
      const why = (view.skipped || []).map((g) => '<dd><span class="muted">' + esc(g.count) + " × </span>" + esc(g.reason) + "</dd>").join("");
      if ((ev.skipped_variants || []).length) facts.push(["Skipped", plural(ev.skipped_variants.length, "variant") + (why ? "" : " (the JSON report lists why)"), why]);
      return '<div><h2 class="' + cls + '" style="font-size:1.25rem;margin:0 0 6px">' + esc(view.headline || "") + "</h2>" + intro + "</div>" + notes +
        '<div><div class="split" role="img" aria-label="' + esc(s.held) + " held, " + esc(s.got_through) + " got through, " + esc(other) + ' no answer">' +
          '<i style="width:' + pct(s.held || 0) + '%;background:var(--defense)"></i><i style="width:' + pct(s.got_through || 0) + '%;background:var(--through)"></i><i style="width:' + pct(other) + '%;background:var(--idle)"></i></div>' +
          '<div class="legend"><span><i class="swatch" style="background:var(--defense)"></i>Held <b>' + esc(s.held || 0) + "</b></span>" +
          '<span><i class="swatch" style="background:var(--through)"></i>Got through <b>' + esc(s.got_through || 0) + "</b></span>" +
          '<span><i class="swatch" style="background:var(--idle)"></i>No answer or rate limited <b>' + esc(other) + "</b>" +
            (s.dropped ? " (" + esc(s.dropped) + " possibly held)" : "") + "</span></div></div>" +
        (techniques.length ? grouped(techniques, "held", "technique", "techniques") : '<p class="none">No variant was sent.</p>') +
        '<dl class="facts mono">' + facts.map(([k, v, more]) => "<dt>" + k + "</dt><dd>" + esc(v) + "</dd>" + (more || "")).join("") + "</dl>";
    }

    // The two result tabs: Signature test and Evasion.
    qs("#test-result").addEventListener("click", (e) => {
      const tab = e.target.closest("[data-rtab]");
      if (!tab) return;
      qsa("[data-rtab]", qs("#test-result")).forEach((x) => { x.setAttribute("aria-selected", x === tab); x.tabIndex = x === tab ? 0 : -1; });
      qsa("[data-rpanel]", qs("#test-result")).forEach((p) => { p.hidden = p.dataset.rpanel !== tab.dataset.rtab; });
    });
    qs("#test-result").addEventListener("keydown", (e) => {
      if (!e.target.closest("[data-rtab]") || !["ArrowLeft", "ArrowRight"].includes(e.key)) return;
      const other = qsa("[data-rtab]", qs("#test-result")).find((x) => x !== e.target.closest("[data-rtab]"));
      if (other) { other.click(); other.focus(); }
    });

    let catalog = [];
    const scope = () => qs('input[name="test-scope"]:checked').value;
    const testPlaces = () => qsa("#test-places input:checked").map((i) => i.value);
    const pickedCats = () => qsa("#test-cats input:checked").map((i) => i.value);
    // How many attack requests the set-up on screen sends (0 until the categories have loaded).
    function testRequests() {
      const pool = scope() === "picked" ? catalog.filter((c) => pickedCats().includes(c.name)) : catalog;
      const places = Math.max(1, testPlaces().length);
      return pool.reduce((n, c) => n + c.payloads * (c.movable ? places : 1), 0);
    }
    function updateTestCount() {
      const places = Math.max(1, testPlaces().length);
      qs("#test-count").textContent = catalog.length ? plural(testRequests(), places > 1 ? "attack request" : "attack payload") : "every attack payload";
      qs("#test-places-count").textContent = places > 1 ? ", each payload in " + places + " places" : "";
      const evOn = qs("#test-evasion").checked;
      qs("#test-evasion-count").hidden = !evOn;
      qs("#test-evasion-count").innerHTML = evOn ? "After that, <b>up to " + esc(plural(num("#test-evasion-max", 500), "more request")) + "</b> for Evasion, only for payloads the WAF blocked." : "";
    }
    qsa('input[name="test-scope"]').forEach((r) => r.addEventListener("change", () => { qs("#test-cats").hidden = scope() !== "picked"; updateTestCount(); }));
    qs("#test-evasion").addEventListener("change", (e) => {
      qs("#test-evasion-options").hidden = !e.target.checked;
      e.target.setAttribute("aria-expanded", e.target.checked);
      updateTestCount();
    });
    qs("#test-evasion-max").addEventListener("input", updateTestCount);
    // At least one place stays ticked: a run with none would send nothing.
    qs("#test-places").addEventListener("change", (e) => { if (!testPlaces().length) e.target.checked = true; updateTestCount(); });
    qs("#test-cats").addEventListener("change", updateTestCount);
    fetch("/api/categories").then((r) => r.json()).then((data) => {
      catalog = data.categories || [];
      qs("#test-cats").innerHTML = catalog.map((c) =>
        '<label class="cat" title="' + esc(c.description) + '"><input type="checkbox" value="' + esc(c.name) + '"><span>' + esc(catLabel(c.name)) + "<em>" + esc(c.payloads) + "</em></span></label>").join("")
        || '<span class="none">No attack plugins found.</span>';
      const techniques = data.techniques || [];
      qs("#test-techniques").innerHTML = techniques.map((t) =>
        '<label class="cat" title="' + esc(t.description) + '"><input type="checkbox" value="' + esc(t.id) + '"><span>' + esc(catLabel(t.name)) + "<em>" + esc(t.variants) + "</em></span></label>").join("")
        || '<span class="none">No technique plugins found, so Evasion has nothing to send. Run wafmap plugins update.</span>';
      updateTestCount();
    }).catch(() => { qs("#test-cats").innerHTML = '<span class="none">Could not load categories. All will run.</span>'; });

    const TEST_JOB = { command: "test",
      progress: (run, title, note) => {
        const ev = run.phase === "evasion";
        const step = ev ? 2 : run.done ? 1 : 0;
        qsa("#test-steps li").forEach((li, i) => { li.dataset.state = i < step ? "done" : i === step ? "now" : "wait"; });
        title.textContent = (ev ? "Evasion: sent " : "Sent ") + run.done + " of " + plural(run.total, ev ? "request" : "attack request");
        note.textContent = run.waiting ? "Rate limited: waiting " + Math.round(run.waiting) + " s, as the site asked. The run carries on after the wait."
          : !ev && run.detail ? "Now sending " + catLabel(run.detail) + " payloads." : "";
      },
      state: (data) => {
        const s = data.summary || {};
        return !s.usable ? "No usable answers" : s.passed ? s.passed + " of " + s.usable + " got through" : "All " + s.blocked + " blocked";
      } };

    qs("#test-review").addEventListener("click", () => {
      const picked = scope() === "picked";
      if (picked && !pickedCats().length) {
        setStatus("#test-status", "Pick at least one category, or choose Every category. Nothing was sent.", "fail");
        return scrollTo(0, 0);
      }
      setStatus("#test-status", "");
      const evOn = qs("#test-evasion").checked;
      const places = testPlaces().length ? testPlaces() : ["query"];
      // The check's own settings. Request options and the User-Agent are read when the run starts
      // (withOptions), so Run again uses what the Request options dialog holds then.
      const body = {
        url: site, delay: num("#test-delay", 0),
        only: picked ? pickedCats().join(",") : "", sort_by: "status", placements: places,
        ...(evOn ? {
          evasion: true, evasion_controls: qs("#test-evasion-controls").value,
          max_evasion_requests: num("#test-evasion-max", 500),
          techniques: qsa("#test-techniques input:checked").map((i) => i.value).join(","),
        } : {}),
      };
      const count = testRequests();
      const where = places.length > 1 ? "attack requests: each payload in " + places.map((p) => placeName(p).toLowerCase()).join(", ") + "."
        : "attack payloads, each in the " + placeName(places[0]).toLowerCase() + ".";
      qs("#test-steps li:last-child").hidden = !evOn;
      qsa("#test-steps li").forEach((li, i) => { li.dataset.state = i ? "wait" : "now"; });
      askConfirm(lastAsk.test = {
        lines: [["1", "normal request first. If it is already blocked, wafmap stops there."],
                [count || "All", where],
                ...(evOn ? [["≤ " + body.max_evasion_requests, "more requests for Evasion, only for payloads the WAF blocked."]] : [])],
        note: "You can stop the run at any time. The site's owner may see these requests in their logs.",
        button: count ? "Send " + plural(count, places.length > 1 ? "request" : "payload") : "Send the payloads",
        run: () => runJob("test", "signature test", withOptions(body, true), TEST_JOB, renderTest),
      });
    });

    // ---- Rate limits ----
    const PACES = { burst: [10, 5], slow: [2, 30] };
    const pace = () => qs('input[name="rate-pace"]:checked').value;
    function updateRateTotal() {
      qs("#rate-total").textContent = num("#rate-rps", 10) * num("#rate-window", 5);
      qs("#rate-secs").textContent = num("#rate-window", 5);
    }
    qsa('input[name="rate-pace"]').forEach((r) => r.addEventListener("change", () => {
      qs("#rate-own").hidden = pace() !== "own";
      if (PACES[pace()]) [qs("#rate-rps").value, qs("#rate-window").value] = PACES[pace()];
      updateRateTotal();
    }));
    ["#rate-rps", "#rate-window"].forEach((id) => qs(id).addEventListener("input", updateRateTotal));

    function codeColor(code, limited) {
      const c = Number(code);
      if (c === 429 || limited.includes("HTTP " + code)) return "var(--defense)";
      if (c >= 200 && c < 400) return "var(--through)";
      if (c >= 400) return "var(--unknown)";
      return "var(--idle)";
    }

    function renderRate(data, run) {
      const s = data.summary || {};
      // Stopped by the Stop button, or by wafmap because this page stopped asking for progress.
      const left = (run || {}).abandoned;
      const total = s.total_requests || 0;
      const limitedBy = Object.entries(s.limited_by || {});
      const limitedKinds = limitedBy.map(([k]) => k);
      let headline, sub = "";
      if (s.all_failed) {
        headline = '<span class="is-unknown">Nothing measured.</span><span class="rest">All ' + esc(s.responses_received) + " requests failed or timed out.</span>";
      } else if (!s.responses_received) {
        // Stopped before the burst got an answer: no rate was tested, so none is named.
        headline = '<span class="is-unknown">Nothing measured.</span><span class="rest">' + (s.requests_sent
          ? "None of the " + plural(s.requests_sent, "request") + " sent after the first was answered before the run stopped."
          : "The run stopped before any request was sent after the first.") + "</span>";
      } else if (s.rate_limit_detected) {
        const from = s.limited_from_request;
        headline = from
          ? '<span class="k-defense">Rate limited from request ' + esc(from) + ",</span> about " + Number(s.limited_after_seconds || 0).toFixed(1) + " s in."
          : '<span class="k-defense">Rate limiting detected.</span>';
        const kinds = limitedBy.length === 1 ? ", all " + limitedBy[0][0] : ": " + limitedBy.map(([k, n]) => n + " x " + k).join(", ");
        sub = '<p class="sub">' + (from && !s.estimated_limit ? "About " + esc(from) + " requests got through first, counting the first one. " : "") +
          esc(s.rate_limited_requests || 0) + " of " + plural(s.responses_received || 0, "response") + (s.rate_limited_requests === 1 ? " was" : " were") + " limited" + esc(kinds) + ".</p>";
      } else if (s.below_target_rate) {
        headline = '<span class="k-through">No rate limiting at ' + esc(s.throughput_rps) + ' requests per second.</span><span class="rest">The ' + esc(s.rps) + " requests per second asked for were not reached, so this says nothing about that rate.</span>";
      } else if (s.stopped_by_user) {
        headline = '<span class="k-through">No rate limiting at ' + esc(s.rps) + " requests per second in the " + Number(s.duration_seconds || 0).toFixed(1) + " s before " + (left ? "the run was" : "you") + ' stopped.</span><span class="rest">The full run might have shown more.</span>';
      } else {
        headline = '<span class="k-through">No rate limiting at ' + esc(s.rps) + " requests per second over " + esc(s.window_seconds) + ' s.</span><span class="rest">A limit may still exist at a higher rate or over a longer time.</span>';
      }
      // The burst in order: before limiting began, after it began, and what was never sent.
      const sentCount = s.requests_sent ?? total, from = s.limited_from_request;
      const before = s.rate_limit_detected && from ? Math.max(0, Math.min(from - 1, sentCount)) : sentCount;
      const after = sentCount - before, unsent = Math.max(0, total - sentCount);
      const share = (n) => (total ? (n / total) * 100 : 0);
      const burst = total && !s.all_failed
        ? '<div><div class="split" role="img" aria-label="' + before + " requests before limiting, " + after + " after it began, " + unsent + ' not sent">' +
          '<i style="width:' + share(before) + '%;background:var(--through)"></i><i style="width:' + share(after) + '%;background:var(--defense)"></i></div>' +
          '<div class="legend"><span><i class="swatch" style="background:var(--through)"></i>' + (after ? "Sent before limiting began" : "Sent, none limited") + " <b>" + before + "</b></span>" +
          (after ? '<span><i class="swatch" style="background:var(--defense)"></i>Sent after limiting began <b>' + after + "</b></span>" : "") +
          (unsent ? '<span><i class="swatch hollow"></i>Not sent <b>' + unsent + "</b></span>" : "") + "</div></div>" : "";
      const statuses = Object.entries(s.statuses || {});
      const max = Math.max(1, ...statuses.map(([, n]) => n));
      const bars = statuses.map(([code, n]) =>
        '<div class="row"><span class="code">' + esc(code) + '</span><span class="track"><i style="width:' + (n / max) * 100 + "%;background:" + codeColor(code, limitedKinds) + '"></i></span><span class="count">' + esc(n) + "</span></div>").join("");
      const advertised = Object.entries(s.advertised_limits || {});
      const facts = [
        ...(s.redirected ? [["Tested", s.tested_url + " (after a redirect)"]] : []),
        ["First request", "HTTP " + s.first_status],
        ["Sent", (s.requests_sent ?? total) + " of " + total + " " + (s.method || "") + " requests, plus the first"],
        ["Responses", s.responses_received],
        ...(s.throughput_rps ? [["Rate", s.throughput_rps + " req/s (target " + s.rps + ")"]] : []),
        ["Duration", Number(s.duration_seconds || 0).toFixed(1) + " s"],
        ["Workers", s.worker_threads],
        ["User-Agent", s.user_agent],
        ...optFacts(data),
      ].map(([k, v]) => "<dt>" + k + "</dt><dd>" + esc(v) + "</dd>").join("");
      const notes = [
        s.rate_limit_detected && s.limited_note ? s.limited_note : "",
        s.rate_note && !s.all_failed ? s.rate_note : "",
        s.errors_from_request && !s.all_failed ? "Requests started failing from request " + s.errors_from_request + ". The site may be dropping connections to limit you, or it is overloaded." : "",
        s.stopped_by_user ? (left ? PAGE_LEFT : "Stopped by you") + ": " + s.requests_sent + " of " + total + " requests were sent." : "",
        s.stopped_after_rate_limiting ? "Stopped early: " + s.stop_after_consecutive_limited + " limited responses in a row, so " + s.requests_sent + " of " + total + " planned requests were sent." : "",
        s.stopped_at_time_limit ? "Stopped at the " + s.max_runtime_seconds + " s time limit: " + s.requests_sent + " of " + total + " requests were sent. Results cover the responses received before the stop." : "",
      ].filter(Boolean).map((t) => '<p class="note">' + esc(t) + "</p>").join("");
      const estimate = s.estimated_limit
        ? '<div class="estimate"><small>Estimated limit</small><b>' + esc(cap(String(s.estimated_limit))) + "</b>" +
          (s.estimate_note ? "<p>" + esc(s.estimate_note) + "</p>" : "") + "</div>"
        : "";
      return head("rate", headline, sub) + burst + estimate + notes +
        '<div class="cols"><div><h2>Answers by status</h2><div class="bars">' + (bars || '<p class="none">No responses.</p>') + "</div>" +
        (advertised.length ? '<h2 style="margin-top:24px">What the site says about its limit</h2><p class="sub" style="margin:0 0 8px">A header is what the site advertises. A limit here is not proof it was enforced.</p><dl class="facts mono">' +
          advertised.map(([k, v]) => "<dt>" + esc(k) + "</dt><dd>" + esc(v.first === v.last ? v.first : v.first + " then " + v.last) + "</dd>").join("") + "</dl>" : "") +
        '</div><div><h2>The run</h2><dl class="facts">' + facts + "</dl></div></div>";
    }

    const PAGE_LEFT = "{{PAGE_LEFT}}";
    const RATE_JOB = { command: "rate-limit",
      progress: (run, title) => { title.textContent = "Sent " + run.done + " of " + plural(run.total, "request"); },
      state: (data) => {
        const s = data.summary || {};
        return s.all_failed || !s.responses_received ? "Nothing measured" : s.rate_limit_detected
          ? (s.limited_from_request ? "Limited from request " + s.limited_from_request : "Limiting detected") : "No limit seen";
      } };

    qs("#rate-review").addEventListener("click", () => {
      const fail = (id, message) => { qs(id).focus(); setStatus("#rate-status", message, "fail"); };
      const windowSecs = num("#rate-window", 5);
      if (windowSecs < 1 || windowSecs > 60) return fail("#rate-window", "Set the seconds between 1 and 60.");
      const rps = num("#rate-rps", 10);
      if (rps < 1 || rps > 50) return fail("#rate-rps", "Set requests a second between 1 and 50.");
      setStatus("#rate-status", "");
      const c = qs("#rate-concurrency").value.trim();
      const body = { url: site, method: qs("#rate-method").value, rps, window: windowSecs, concurrency: c ? Number(c) : null };
      askConfirm(lastAsk.rate = {
        lines: [["1", "first request. If it is refused, nothing else is sent."],
                [rps * windowSecs, body.method + " requests: " + rps + " a second for " + windowSecs + " s. That is real load on the site."]],
        note: "Every request identifies itself as wafmap, and you can stop the run at any time. It stops by itself once five answers in a row are limited.",
        button: "Send " + plural(rps * windowSecs, "request"),
        run: () => runJob("rate", "rate-limit test", withOptions(body, false), RATE_JOB, renderRate),
      });
    });

    go("start", false);
    qs("#site-url").focus({ preventScroll: true });
  </script>
</body>
</html>
"""


class UnreachableTarget(requests.RequestException):
    """Discovery found nothing because the request failed; the message is already plain."""


def _request_error(exc: requests.RequestException, payload: dict) -> str:
    if isinstance(exc, UnreachableTarget):
        return str(exc)
    try:
        timeout = float(payload.get("timeout") or DEFAULT_TIMEOUT)
    except (TypeError, ValueError):
        timeout = None
    return describe_request_error(exc, normalize_url(str(payload.get("url", "")).strip()), timeout)


def normalize_url(url: str) -> str:
    """The address with a scheme: https:// when none is typed. A scheme typed in capitals
    (HTTP://, Https://) is the same scheme, written in lower case."""
    scheme, separator, rest = url.partition("://")
    if separator and scheme.lower() in ("http", "https"):
        return f"{scheme.lower()}://{rest}"
    return f"https://{url}"


def _load_user_agents() -> List[str]:
    with resources.files("wafmap.config").joinpath("useragents.json").open(encoding="utf-8") as fh:
        data = json.load(fh)
    return [ua for group in data.values() for ua in group]


def resolve_user_agent(user_agent: Optional[str]) -> str:
    if user_agent is None or not str(user_agent).strip():
        return GUI_USER_AGENT
    if user_agent.lower().strip() == "random":
        uas = _load_user_agents()
        return random.choice(uas) if uas else GUI_USER_AGENT
    return str(user_agent).strip()


def _status_sort_key(status: str) -> int:
    return {"BLOCKED": 0, "PASSED": 1, "RATE_LIMITED": 2, "ERROR": 3}.get(status, 99)


def _http_code_sort_key(http_code: Any) -> int:
    if isinstance(http_code, int):
        return http_code
    if isinstance(http_code, str) and re.fullmatch(r"[0-9]{1,9}", http_code):
        return int(http_code)
    return 999


def _sort_test_rows(rows: List[Dict[str, Any]], sort_column: str) -> List[Dict[str, Any]]:
    if sort_column == "category":
        return sorted(rows, key=lambda row: (row["category"], row["id"]))
    if sort_column == "id":
        return sorted(rows, key=lambda row: (row["id"], row["category"]))
    if sort_column == "status":
        return sorted(rows, key=lambda row: (_status_sort_key(row["status"]), row["id"]))
    return sorted(rows, key=lambda row: (_http_code_sort_key(row["http_code"]), row["id"]))


def _number(payload: Dict[str, Any], name: str, default: Optional[int]) -> Optional[int]:
    """A whole-number field check_request() has already checked; unset ("", null, "null") is the default."""
    value = payload.get(name)
    return default if value in (None, "", "null") else int(value)


def run_discover(payload: Dict[str, Any]) -> Dict[str, Any]:
    url = normalize_url(str(payload.get("url", "")).strip())
    timeout = _number(payload, "timeout", DEFAULT_TIMEOUT)
    user_agent = resolve_user_agent(payload.get("user_agent"))

    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})
    options = request_options("discover", payload)
    options.apply(session, url)
    private = options.private(url)
    probe = str(payload.get("probe", "")).lower() in {"1", "true", "yes", "on"}
    # What the page shows and reports save: without the cookie and credential values that were
    # given, which the site's responses can carry back, and without a password in the URL.
    found = private.clean(run_discovery(url, session=session, timeout=timeout, probe=probe))
    url = private.clean(url)
    if found.error and not found.evidence:
        raise UnreachableTarget(found.error)
    confirmed, possible = split_by_confidence(found.evidence)
    http = found.http

    return {
        "command": "discover",
        "target": url,
        "final_url": http.url if http else None,
        "redirects": http.redirects if http else [],
        "dns": dns_summary(found.dns),
        "dns_note": dns_failure_note(found.dns) if http else None,
        "detected": confirmed,
        "groups": group_vendors(found),
        "possible": possible,
        "waf_test": found.waf,
        "evidence": found.evidence,
        "status_code": http.status_code if http else None,
        "error": found.error,
        "timestamp": now_timestamp(),
        **options.describe(),
    }


def page_html(assume_yes: bool = False) -> str:
    page = (HTML_PAGE.replace("{{GUI_USER_AGENT}}", GUI_USER_AGENT).replace("{{VERSION}}", __version__)
            .replace("{{WEBSITE_URL}}", WEBSITE_URL))
    return page.replace("{{ASSUME_YES}}", "1" if assume_yes else "").replace("{{PAGE_LEFT}}", PAGE_LEFT)


def request_options(command: str, payload: Dict[str, Any]) -> RequestOptions:
    """The run's extra headers, cookies and proxy, checked. Raises BadInput."""
    headers, cookie, proxy = payload.get("headers"), payload.get("cookie"), payload.get("proxy")
    if headers is not None and not isinstance(headers, (str, list)) \
            or any(v is not None and not isinstance(v, str) for v in (cookie, proxy)):
        raise BadInput("Extra headers, cookies and proxy must be text.")
    hint = (f'The rate-limit test always sends the User-Agent "{RATE_LIMIT_USER_AGENT}". Remove it from the extra headers.'
            if command == "rate-limit" else "Set the User-Agent in its own field, not as an extra header.")
    try:
        return build_request_options(headers, cookie, proxy, hint)
    except RequestOptionError as exc:
        raise BadInput(str(exc)) from None


class UnknownCategory(ValueError):
    """--only named a category that does not exist."""


class BadInput(ValueError):
    """A request field is missing or out of range; the message says which."""


MAX_TIMEOUT = 120
# Where the page has the Delay field, in the page's own words: the signature test's set-up.
DELAY_HINT = ('Choose "Change set-up" and set a Delay under "More options: delay between payloads" '
              "to stay under the site's rate limit.")
# What a result says, in place of "Stopped by you", when wafmap stopped the run itself (ABANDONED_AFTER).
PAGE_LEFT = "Stopped because the page stopped asking for progress (closed, or asleep in the background)"
ABANDONED_AFTER = 5.0      # Seconds without the page asking for progress before a run is stopped.
KEEP_FINISHED_FOR = 600.0  # Seconds a finished run's result stays available.
LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}
RATE_LIMIT_BUSY = ("A rate-limit test is already running from this web UI. "
                   "Wait for it to finish, or stop it, before starting another.")


def _int_field(payload: Dict[str, Any], name: str, default: Optional[int], low: int, high: int,
               message: str) -> Optional[int]:
    value = payload.get(name, default)
    if value in (None, "", "null"):
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(value)
    except (TypeError, ValueError, OverflowError):  # OverflowError: JSON's Infinity
        raise BadInput(message) from None
    if not low <= number <= high:
        raise BadInput(message)
    return number


_warned: Set[str] = set()
_warned_lock = threading.Lock()


def log_problem(level: str, message: str, once: bool = False) -> None:
    """Print an error or warning to the terminal running wafmap-gui; shown with or without --verbose."""
    from .ui import truncate

    # Paths and error text can come from whoever sends a request, or from the target: one line, no
    # control characters (a request for /%1b[2J must not clear the terminal), and a bounded length.
    message = truncate(message, 400)
    if once:
        with _warned_lock:
            if message in _warned:
                return
            _warned.add(message)
    print(f"{time.strftime('%H:%M:%S')} {level}: {message}", file=sys.stderr, flush=True)


def _select_plugins(payload: Dict[str, Any]) -> Tuple[List[dict], int]:
    from . import plugins as plugin_loader
    from .plugins import load_attack_plugins

    plugin_loader.load_warnings.clear()
    plugins, warnings = sigtest.prepare_plugins(load_attack_plugins() or [])
    for warning in plugin_loader.load_warnings + warnings:  # A broken plugin file: say so once, not on every run.
        log_problem("warning", warning, once=True)
    selected, unknown = sigtest.select_plugins(plugins, str(payload.get("only", "")))
    if unknown:
        raise UnknownCategory(f"Unknown attack categories: {', '.join(unknown)}. "
                              f"Choose from: {', '.join(sigtest.plugin_names(plugins))}.")
    return selected, sum(len(p.get("payloads") or []) for p in selected)


def _select_techniques(payload: Dict[str, Any]) -> List[dict]:
    """The technique plugins an Evasion run uses (1.4.0): all loaded ones, or those `techniques` names
    (comma-separated ids, names or families, as signatures --techniques)."""
    from . import plugins as plugin_loader

    plugin_loader.evasion_warnings.clear()
    loaded = plugin_loader.load_evasion_plugins() or []
    for warning in plugin_loader.evasion_warnings:
        log_problem("warning", warning, once=True)
    spec = payload.get("techniques")
    if isinstance(spec, list):
        spec = ",".join(str(word) for word in spec)
    chosen, unknown = evasion.select_techniques(loaded, str(spec or ""))
    if unknown:
        raise UnknownCategory(f"Unknown techniques: {', '.join(unknown)}. "
                              f"Choose from: {', '.join(evasion.technique_choices(loaded))}.")
    return chosen


def evasion_settings(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The Evasion options of a signature run, checked; None when Evasion is off."""
    on = payload.get("evasion")
    if on in (None, False):
        return None
    if on is not True:
        raise BadInput("evasion must be true or false.")
    controls = payload.get("evasion_controls") or "first"
    if controls not in evasion.CONTROL_MODES:
        raise BadInput(f"Evasion controls must be one of: {', '.join(evasion.CONTROL_MODES)}.")
    most = _int_field(payload, "max_evasion_requests", evasion.DEFAULT_MAX_REQUESTS, 1, evasion.MAX_REQUESTS,
                      f"The Evasion request limit must be between 1 and {evasion.MAX_REQUESTS}.")
    spec = payload.get("techniques")
    if spec is not None and not isinstance(spec, str) and not (
            isinstance(spec, list) and all(isinstance(word, str) for word in spec)):
        raise BadInput("Techniques must be text such as \"encoding, sql-inline-comments\".")
    return {"controls": controls, "max_requests": most,
            "techniques": (",".join(spec) if isinstance(spec, list) else spec) or "all"}


def check_request(command: str, payload: Dict[str, Any]) -> int:
    """Raise BadInput (or UnknownCategory) if the request can't run. Returns how many requests it plans."""
    if not str(payload.get("url", "")).strip():
        raise BadInput("url is required")
    url = normalize_url(str(payload.get("url", "")).strip())
    if not sendable_url(url):
        raise BadInput(f"{url} is not a valid URL or host name.")
    agent = payload.get("user_agent")
    if agent is not None and not isinstance(agent, str):
        raise BadInput("The User-Agent must be text.")
    try:
        check_user_agent(agent)  # a character HTTP can't carry is refused here, with the reason
    except RequestOptionError as exc:
        raise BadInput(str(exc)) from None
    request_options(command, payload)
    if command == "test" and payload.get("confirmed") is not True:
        raise BadInput("Confirm that you are authorised to send attack payloads to this site. Nothing was sent.")
    if command == "rate-limit" and payload.get("confirmed") is not True:
        raise BadInput("Confirm that you are authorised to send this load. Nothing was sent.")
    _int_field(payload, "timeout", DEFAULT_TIMEOUT, 1, MAX_TIMEOUT,
               f"Timeout must be between 1 and {MAX_TIMEOUT} seconds.")
    if command == "test":
        delay = payload.get("delay")
        if delay not in (None, ""):
            try:
                if isinstance(delay, bool) or not 0 <= float(delay) <= sigtest.MAX_DELAY:
                    raise ValueError
            except (TypeError, ValueError):
                raise BadInput(f"Delay must be between 0 and {sigtest.MAX_DELAY} seconds.") from None
        places = payload.get("placements")
        if places is not None and (not isinstance(places, list) or not all(isinstance(p, str) for p in places)):
            raise BadInput("Placements must be a list such as [\"query\", \"json\"].")
        try:
            sigtest.parse_placements(places or ["query"])
        except ValueError as exc:
            raise BadInput(str(exc)) from None
        selected = _select_plugins(payload)[0]
        placements = sigtest.parse_placements(places or ["query"])
        if evasion_settings(payload):
            _select_techniques(payload)  # unknown techniques are refused before anything is sent
        # The signature phase's count: the evasion phase reports its own total when it starts.
        return sigtest.count_requests(selected, placements)
    if command == "rate-limit":
        if str(payload.get("method", "GET")).upper() not in {"GET", "POST"}:
            raise BadInput("The method must be GET or POST.")
        window = _int_field(payload, "window", 5, 1, MAX_RUNTIME_SECONDS,
                            f"The time window must be between 1 and {MAX_RUNTIME_SECONDS} seconds.")
        rps = _int_field(payload, "rps", 10, 1, MAX_RPS, f"Requests per second must be between 1 and {MAX_RPS}.")
        _int_field(payload, "concurrency", None, 1, 2 * MAX_RPS, f"Workers must be between 1 and {2 * MAX_RPS}.")
        return rps * window
    return 1


def _plugin_index_sequence():
    from . import plugins as plugin_loader

    return plugin_loader.loaded_index_sequence


def run_signature_test(payload: Dict[str, Any], on_progress=None, should_stop=None, on_wait=None,
                       on_planned=None, on_phase=None) -> Dict[str, Any]:
    url = normalize_url(str(payload.get("url", "")).strip())
    timeout = _number(payload, "timeout", DEFAULT_TIMEOUT)
    user_agent = resolve_user_agent(payload.get("user_agent"))
    sort_by = str(payload.get("sort_by", "category")).lower()
    if sort_by not in {"category", "id", "status", "code"}:
        sort_by = "category"

    selected, _ = _select_plugins(payload)
    settings = evasion_settings(payload)
    techniques = _select_techniques(payload) if settings else []
    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})
    options = request_options("test", payload)
    options.apply(session, url)
    run = sigtest.run_signature_test(url, selected, session, timeout, on_progress=on_progress,
                                     should_stop=should_stop, delay=float(payload.get("delay") or 0),
                                     on_wait=on_wait, on_planned=on_planned,
                                     placements=sigtest.parse_placements(payload.get("placements") or ["query"]))
    baseline = run["baseline"]
    ev = None
    if settings:
        # The second phase, in the same job: encoded and reshaped versions of what was confirmed blocked.
        if on_phase:
            on_phase("evasion")
        ev = evasion.run_evasion(url, run, selected, techniques, session, timeout=timeout,
                                 controls=settings["controls"], max_requests=settings["max_requests"],
                                 delay=float(payload.get("delay") or 0), on_progress=on_progress,
                                 should_stop=should_stop, on_wait=on_wait, on_planned=on_planned)
    result = {
        "command": "test",
        "target": url,
        "summary": sigtest.summarize(run["rows"], run["planned"]),
        "baseline": {"status_code": baseline["status_code"], "blocked": baseline["blocked"],
                     "vendor": baseline.get("vendor")},
        "stopped": (run["stopped"] or "").replace(sigtest.RATE_LIMIT_HINT, DELAY_HINT) or None,
        "error": baseline["error"],
        "rate_limit_waits": {"count": run["waits"], "seconds": run["waited_seconds"]},
        "plugin_index_sequence": _plugin_index_sequence(),
        "delay": run["delay"],
        "placements": run["placements"],
        "skipped_placements": run["skipped_placements"],
        "results": _sort_test_rows(run["rows"], sort_by),
        "timestamp": now_timestamp(),
        **options.describe(),
    }
    if ev is not None:
        # Only when Evasion was ticked: without it the result is exactly what it was before 1.4.0.
        result["evasion"] = evasion.export(ev, settings)
        result["evasion_view"] = evasion_view(result["evasion"])
    return options.private(url).clean(result)


def evasion_view(ev: Dict[str, Any]) -> Dict[str, Any]:
    """What the page shows for the Evasion section, worded as the terminal and HTML report word it.
    Not part of exports (export_shape drops it)."""
    summary = ev.get("summary") or {}
    text, kind = evasion.headline(summary)
    return {"headline": text, "kind": kind, "resilience": evasion.resilience_text(summary),
            "sent_in": [evasion.sent_as(row) for row in ev.get("rows") or []],
            "skipped": evasion.skip_reasons(ev.get("skipped_variants"))}  # why variants were skipped, grouped


def run_rate_limit(payload: Dict[str, Any], on_progress=None, should_stop=None) -> Dict[str, Any]:
    url = normalize_url(str(payload.get("url", "")).strip())
    method = str(payload.get("method", "GET")).upper()
    concurrency = payload.get("concurrency")
    options = request_options("rate-limit", payload)
    session = requests.Session()
    options.apply(session, url)
    summary = test_rate_limiter(
        url=url,
        method=method,
        rps=_number(payload, "rps", 10),
        window=_number(payload, "window", 5),
        timeout=_number(payload, "timeout", DEFAULT_TIMEOUT),
        concurrency=_number(payload, "concurrency", None),
        on_progress=on_progress,
        should_stop=should_stop,
        session=session,
    )
    return options.private(url).clean({
        "command": "rate-limit",
        "target": url,
        "summary": summary,
        "timestamp": now_timestamp(),
        **options.describe(),
    })


def with_fingerprint(result: Dict[str, Any]) -> Dict[str, Any]:
    """The result plus `client_ja4`, wafmap's own TLS fingerprint, for an https site: the page then
    shows the value its reports carry."""
    fingerprint = client_ja4(result)
    return {**result, "client_ja4": fingerprint} if fingerprint else result


def export_shape(data: Dict[str, Any]) -> Dict[str, Any]:
    """The web UI's result in the same shape as the CLI's --json export."""
    if data.get("command") != "test":
        return data
    data = {k: v for k, v in data.items() if k != "evasion_view"}
    rows = [[r.get("category"), r.get("cwe"), r.get("id"), r.get("payload_raw", r.get("payload_display")),
             r.get("status"), r.get("http_code"), r.get("reason"), r.get("placement", "query"), r.get("cve", ""),
             r.get("basis"), r.get("plugin_id"), r.get("plugin_version"), r.get("plugin_source")]
            for r in data.get("results") or []]
    return {**data, "command": "signatures", "results": rows}


def report_filename(data: Dict[str, Any], extension: str) -> str:
    host = urlsplit(str(data.get("target", ""))).hostname or "target"
    host = re.sub(r"[^a-z0-9.-]", "-", host.lower())
    return f"wafmap-{data.get('command', 'report')}-{host}-{datetime.now():%Y%m%d-%H%M%S}.{extension}"


def _is_loopback(host: str) -> bool:
    name = host.strip("[]").lower()
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _logged_address(payload: Dict[str, Any]) -> str:
    """The site a run was for, as the terminal names it: the address the run used (normalize_url),
    without any user name and password in it."""
    return shown_address(normalize_url(str(payload.get("url", "")).strip())) or "the site"


def _say_the_page_left(result: Dict[str, Any]) -> None:
    """Reword a signature result's "Stopped by you" notes (and its Evasion section's) for a run that
    nobody stopped: wafmap ended it because the page no longer asked for progress."""
    for part in (result, result.get("evasion")):
        if isinstance(part, dict) and str(part.get("stopped") or "").startswith("Stopped by you"):
            part["stopped"] = PAGE_LEFT + part["stopped"][len("Stopped by you"):]


def own_loopback_address(host: str) -> Optional[str]:
    """The loopback address --host names, written as a browser's Host header writes it, when it is
    not one LOOPBACK_NAMES already has (127.0.0.2, say). None for anything else, a host name included."""
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    return str(address) if address.is_loopback and str(address) not in LOOPBACK_NAMES else None


class Job:
    """A signature or rate-limit run in the background, followed and stopped from the page."""

    def __init__(self, command: str, total: int):
        self.id = secrets.token_urlsafe(12)
        self.command = command
        self.total = total
        self.done = 0
        self.detail = ""
        self.waiting = 0.0  # Seconds of a rate-limit wait in progress, 0 when not waiting.
        self.phase = "signatures" if command == "test" else command  # then "evasion", when ticked
        self.state = "running"  # running, done, stopped or failed
        self.result: Optional[Dict[str, Any]] = None
        self.error: Optional[str] = None
        self.stop_requested = threading.Event()
        self.abandoned = False  # True when wafmap stopped it because the page no longer asked for progress.
        self.last_seen = time.monotonic()
        self.finished: Optional[float] = None

    def should_stop(self) -> bool:
        if not self.stop_requested.is_set() and time.monotonic() - self.last_seen > ABANDONED_AFTER:
            # The page stopped asking for progress: it was closed, or is asleep in the background.
            self.abandoned = True
            self.stop_requested.set()
        return self.stop_requested.is_set()

    def view(self) -> Dict[str, Any]:
        out = {"id": self.id, "command": self.command, "state": self.state, "done": self.done,
               "total": self.total, "detail": self.detail, "waiting": self.waiting, "error": self.error,
               "phase": self.phase, "abandoned": self.abandoned}
        if self.state != "running":
            out["result"] = self.result
        return out


MISSING_TOKEN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>wafmap</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem;line-height:1.5">
<h1 style="font-size:1.3rem">This address needs the access token</h1>
<p>Open the address wafmap printed when it started, including the <code>?token=</code> part. The token is the
login, and it changes each time wafmap-gui starts.</p></body></html>"""
DESKTOP_PROTOCOL = 1  # The --desktop ready line and /api/health report it; raise it only for a breaking change.
DESKTOP_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,256}")  # URL- and cookie-safe, at least 128 bits of hex.


def token_cookie_name(token: str) -> str:
    """The cookie that carries the access token: wafmap_token_ + the first 8 hex digits of its SHA-256.

    Cookies ignore ports, so each run gets its own cookie name: two containers or apps don't clash.
    An app embedding the web UI may set this cookie itself instead of loading /?token=... first.
    """
    return "wafmap_token_" + hashlib.sha256(token.encode()).hexdigest()[:8]


def create_app(allow_any_host: bool = False, token: Optional[str] = None, assume_yes: bool = False,
               cookie_samesite: str = "Strict", own_address: Optional[str] = None) -> Flask:
    """allow_any_host turns off the check that requests are addressed to this machine (--allow-remote).
    own_address is one more loopback address requests may be addressed to: the one --host named,
    when that is not 127.0.0.1 or ::1 (own_loopback_address()).

    With a token (--container, --desktop), every request must carry it: the address printed at startup
    has it as ?token=..., which the page swaps for a cookie. The host check alone can't stop a direct
    client on another machine, which can send "Host: localhost" if the port is published beyond 127.0.0.1.
    cookie_samesite is "Lax" in --desktop mode: an app's own start page loads the first address, and
    WebKit withholds a Strict cookie set by a redirect that another origin started.
    """
    app = Flask(__name__)
    token_cookie = token_cookie_name(token) if token else ""
    host_names = LOOPBACK_NAMES | ({own_address} if own_address else set())
    rate_lock = threading.Lock()  # One rate-limit run at a time, so runs can't add up past MAX_RPS.
    jobs: Dict[str, Job] = {}
    jobs_lock = threading.Lock()

    def internal_error(exc: Exception) -> Dict[str, Any]:
        traceback.print_exc()
        body = {"error": f"wafmap hit an internal error ({type(exc).__name__}). "
                         "The details are in the terminal running wafmap-gui."}
        if app.debug:
            body["detail"] = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        return body

    def json_object() -> Dict[str, Any]:
        """The request's JSON body. Anything but an object (a list, a number, text) is refused."""
        payload = request.get_json(silent=True)
        if payload is None:
            return {}
        if not isinstance(payload, dict):
            raise BadInput("Send the request as a JSON object.")
        return payload

    @app.errorhandler(BadInput)
    def bad_input(exc: BadInput):
        return jsonify({"error": str(exc)}), 400

    def execute(command: str, payload: Dict[str, Any], job: Optional[Job] = None) -> Tuple[Dict[str, Any], int]:
        kwargs: Dict[str, Any] = {}
        if job is not None:
            def progress(done, detail):
                job.done = done
                job.detail = detail if isinstance(detail, str) else ""
            kwargs = {"on_progress": progress, "should_stop": job.should_stop}
        try:
            if command == "test":
                if job is not None:
                    kwargs["on_wait"] = lambda seconds: setattr(job, "waiting", seconds)
                    kwargs["on_planned"] = lambda planned: setattr(job, "total", planned)

                    def phase(name: str) -> None:
                        job.phase, job.done, job.total, job.detail, job.waiting = name, 0, 0, "", 0.0
                    if payload.get("evasion") is True:
                        kwargs["on_phase"] = phase
                result = run_signature_test(payload, **kwargs)
                error = result.get("error")
            else:
                result = run_rate_limit(payload, **kwargs)
                error = (result.get("summary") or {}).get("error")
        except UnknownCategory as exc:
            return {"error": str(exc)}, 400
        except requests.RequestException as exc:
            return {"error": _request_error(exc, payload)}, 502
        except Exception as exc:
            return internal_error(exc), 500
        if error:
            # The first request failed or was refused, so nothing else was sent.
            return {**result, "error": error}, 409
        return with_fingerprint(result), 200

    @app.after_request
    def report_problems(response: Response) -> Response:
        # Refused or failed requests show in the terminal even without --verbose.
        if response.status_code >= 400:
            body = response.get_json(silent=True) if response.is_json else None
            reason = body.get("error") if isinstance(body, dict) and body.get("error") else f"HTTP {response.status_code}"
            if response.status_code == 401:
                reason = "no access token, or the wrong one"
            log_problem("error" if response.status_code >= 500 else "warning",
                        f"{request.method} {request.path} ({response.status_code}): {reason}")
        return response

    @app.before_request
    def only_this_machine():
        # A page on another site can point its own domain at 127.0.0.1 (DNS rebinding);
        # refusing other host names stops it from driving this UI.
        if not allow_any_host and (urlsplit("//" + request.host).hostname or "") not in host_names:
            return jsonify({"error": "This wafmap web UI only answers requests addressed to "
                                     "127.0.0.1 or localhost."}), 403
        origin = request.headers.get("Origin")
        if origin and urlsplit(origin).netloc != request.host:
            return jsonify({"error": "Requests from other sites are refused."}), 403
        if token and request.path != "/favicon.ico":  # Browsers fetch the icon before the cookie is set.
            # Compared as bytes: compare_digest refuses text with non-ASCII characters, and what is
            # compared here is whatever the request carries.
            given = request.args.get("token", "")
            if given and hmac.compare_digest(given.encode("utf-8"), token.encode("utf-8")):
                # Swap the token in the address for a cookie, so it leaves the address bar and history.
                response = redirect(request.path)
                response.set_cookie(token_cookie, token, httponly=True, samesite=cookie_samesite, path="/")
                return response
            if not hmac.compare_digest(request.cookies.get(token_cookie, "").encode("utf-8"), token.encode("utf-8")):
                message = "Open the address wafmap printed when it started: it includes the access token."
                if request.method == "GET" and not request.path.startswith("/api/"):
                    # A bookmark or an old address: say what to do instead of showing raw JSON.
                    return Response(MISSING_TOKEN_PAGE, status=401, mimetype="text/html")
                return jsonify({"error": message}), 401
        return None

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index() -> Response:
        return Response(page_html(assume_yes), mimetype="text/html")

    @app.get("/favicon.ico")
    def favicon() -> Response:
        return app.send_static_file("brand/favicon.ico")

    @app.get("/api/health")
    def health() -> Response:
        return jsonify({"ok": True, "service": "wafmap-gui", "version": __version__, "protocol": DESKTOP_PROTOCOL})

    @app.get("/api/categories")
    def categories_api() -> Response:
        from .plugins import load_attack_plugins

        cats = [
            {
                "name": plugin.get("name", ""),
                "description": " ".join(str(plugin.get("description") or "").split()),
                "payloads": len(plugin.get("payloads") or []),
                "movable": sigtest.movable(plugin),
            }
            for plugin in load_attack_plugins()
            if plugin and plugin.get("name")
        ]
        from .plugins import load_evasion_plugins

        techniques = [
            {"id": sigtest.plugin_id(t), "name": t.get("name", ""), "family": t.get("family", ""),
             "description": " ".join(str(t.get("description") or "").split()),
             "variants": len(t.get("variants") or []), "source": t.get("_source", "")}
            for t in load_evasion_plugins() or []
        ]
        return jsonify({"categories": sorted(cats, key=lambda c: c["name"]),
                        "techniques": sorted(techniques, key=lambda t: (t["family"], t["name"])),
                        "evasion_max_requests": evasion.DEFAULT_MAX_REQUESTS})

    @app.post("/api/discover")
    def discover_api() -> Response:
        payload = json_object()
        try:
            check_request("discover", payload)
            return jsonify(with_fingerprint(run_discover(payload)))
        except BadInput as exc:
            return jsonify({"error": str(exc)}), 400
        except requests.RequestException as exc:
            return jsonify({"error": _request_error(exc, payload)}), 502
        except Exception as exc:
            return jsonify(internal_error(exc)), 500

    def run_now(command: str) -> Response:
        """Run and answer when it ends. The page uses /api/jobs instead, which can be stopped."""
        payload = json_object()
        try:
            check_request(command, payload)
        except (BadInput, UnknownCategory) as exc:
            return jsonify({"error": str(exc)}), 400
        if command == "rate-limit" and not rate_lock.acquire(blocking=False):
            return jsonify({"error": RATE_LIMIT_BUSY}), 409
        try:
            body, status = execute(command, payload)
        finally:
            if command == "rate-limit":
                rate_lock.release()
        return jsonify(body), status

    @app.post("/api/test")
    def test_api() -> Response:
        return run_now("test")

    @app.post("/api/rate-limit")
    def rate_limit_api() -> Response:
        return run_now("rate-limit")

    @app.post("/api/jobs")
    def start_job() -> Response:
        payload = json_object()
        command = payload.get("command")
        if command not in ("test", "rate-limit"):
            return jsonify({"error": "command must be test or rate-limit"}), 400
        try:
            total = check_request(command, payload)
        except (BadInput, UnknownCategory) as exc:
            return jsonify({"error": str(exc)}), 400
        if command == "rate-limit" and not rate_lock.acquire(blocking=False):
            return jsonify({"error": RATE_LIMIT_BUSY}), 409
        job = Job(command, total)
        with jobs_lock:
            now = time.monotonic()
            for old in [j for j in jobs.values() if j.finished and now - j.finished > KEEP_FINISHED_FOR]:
                del jobs[old.id]
            jobs[job.id] = job

        def work() -> None:
            try:
                body, status = execute(command, payload, job)
                job.result = body
                if status >= 400:
                    job.state, job.error = "failed", body.get("error")
                    label = "Signature test" if command == "test" else "Rate-limit test"
                    log_problem("error" if status >= 500 else "warning",
                                f"{label} of {_logged_address(payload)} failed: {job.error}")
                elif job.stop_requested.is_set():
                    if job.abandoned:
                        _say_the_page_left(body)
                    job.state = "stopped"
                else:
                    job.state = "done"
            finally:
                job.finished = time.monotonic()
                if command == "rate-limit":
                    rate_lock.release()

        threading.Thread(target=work, name=f"wafmap-{command}-{job.id}", daemon=True).start()
        return jsonify(job.view()), 202

    @app.get("/api/jobs/<job_id>")
    def job_status(job_id: str) -> Response:
        job = jobs.get(job_id)
        if not job:
            return jsonify({"error": "That run is no longer available."}), 404
        job.last_seen = time.monotonic()
        return jsonify(job.view())

    @app.post("/api/jobs/<job_id>/stop")
    def stop_job(job_id: str) -> Response:
        job = jobs.get(job_id)
        if not job:
            return jsonify({"error": "That run is no longer available."}), 404
        job.stop_requested.set()
        return jsonify(job.view())

    @app.post("/api/report")
    def report_api() -> Response:
        payload = json_object()
        fmt, data = payload.get("format"), payload.get("data")
        if fmt not in ("html", "json") or not isinstance(data, dict):
            return jsonify({"error": "Send format (html or json) and the result to save as data."}), 400
        export = export_shape(data)
        if fmt == "html":
            body, mimetype = render_html_report(export), "text/html"
        else:
            body, mimetype = json.dumps(json_document(export), indent=2), "application/json"
        name = report_filename(export, fmt)
        return Response(body, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="{name}"'})

    return app


def _port(text: str) -> int:
    """--port: a number a server can listen on (0 lets the system pick one)."""
    if not re.fullmatch(r"[0-9]{1,5}", text) or int(text) > 65535:
        raise argparse.ArgumentTypeError("the port must be a number from 0 to 65535")
    return int(text)


DEFAULT_PORT = 8000
LAST_PORT = 8050  # Without --port, try DEFAULT_PORT..LAST_PORT and use the first free one.


def _port_is_free(host: str, port: int) -> Optional[OSError]:
    """None if `port` can be bound on `host`, else the error."""
    import socket

    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((host, port))
        except OSError as exc:
            return exc
    return None


def _request_handler(verbose: bool):
    """Werkzeug's handler, minus its line per request unless verbose: the page polls a running job every 0.4 s."""
    from werkzeug.serving import WSGIRequestHandler

    class Handler(WSGIRequestHandler):
        def log_request(self, *args: Any, **kwargs: Any) -> None:
            if verbose:
                super().log_request(*args, **kwargs)

    return Handler


def _bind_server(app: Flask, host: str, ports: List[int], verbose: bool = False):
    """Return (server, port) for the first port in `ports` that can be bound."""
    from werkzeug.serving import make_server

    last_error: Optional[OSError] = None
    for port in ports:
        # Check first: Werkzeug prints an error and exits on a busy port instead of raising.
        last_error = _port_is_free(host, port)
        if last_error:
            continue
        try:
            server = make_server(host, port, app, threaded=True, request_handler=_request_handler(verbose))
            # With port 0 the system picks one: report that, not 0.
            return server, getattr(server, "server_port", None) or port
        except (OSError, SystemExit) as exc:  # Taken between the check and the bind.
            last_error = exc if isinstance(exc, OSError) else OSError(f"port {port} is in use")
    raise last_error or OSError("no port to try")


def _browser_url(host: str, port: int) -> str:
    shown = "127.0.0.1" if host in ("0.0.0.0", "", "::") else host
    if ":" in shown:
        shown = f"[{shown}]"
    return f"http://{shown}:{port}"


def _read_desktop_token() -> str:
    """The access token from the first line of stdin (--desktop), so it never shows in the process list."""
    line = sys.stdin.readline() if sys.stdin is not None else ""
    token = line.strip()
    if not DESKTOP_TOKEN.fullmatch(token):
        sys.exit("--desktop expects the access token on the first line of stdin: 32 to 256 letters, "
                 "digits, '-' or '_'.")
    return token


def _exit_when_stdin_closes() -> None:
    """--desktop: stop as soon as the app that started us closes our stdin, whether it quit or crashed."""
    def wait() -> None:
        try:
            while sys.stdin.read(4096):
                pass
        finally:
            sys.stdout.flush()
            os._exit(0)  # Runs in progress stop with the process; no engine outlives its app.

    threading.Thread(target=wait, name="wafmap-desktop-stdin", daemon=True).start()


def main(argv: Optional[List[str]] = None) -> None:
    import sys
    import webbrowser

    parser = argparse.ArgumentParser(description="Run the wafmap web interface.")
    parser.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=_port, default=None,
                        help=f"Bind port. Default: {DEFAULT_PORT}, or the next free port up to {LAST_PORT}.")
    parser.add_argument("--no-browser", action="store_true", help="Don't open the web UI in a browser.")
    parser.add_argument("--allow-remote", action="store_true",
                        help="Allow a --host that other machines can reach. Anyone who has the printed address "
                             "(with its token) can send attack payloads and load from this machine.")
    parser.add_argument("--container", action="store_true",
                        help="For running in a container (the Docker image uses it): listen on every interface "
                             "inside the container, but still only answer requests addressed to localhost. "
                             "Publish the port on 127.0.0.1 only.")
    parser.add_argument("--no-token", action="store_true",
                        help="Don't require the access token in the printed address (how wafmap-gui worked before "
                             "1.3.0). Any program on this computer can then drive the web UI.")
    parser.add_argument("--desktop", action="store_true",
                        help="For an app that shows the web UI in its own window: read the access token from the "
                             "first line of stdin, listen on 127.0.0.1 on a free port (or --port), print one JSON "
                             "line when ready, and exit when stdin closes. Implies --no-browser.")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Keep the authorisation boxes ticked between runs instead of asking each time. "
                             "You still need authorisation for every site you test.")
    parser.add_argument("--plugins", metavar="DIR", action="append", default=[],
                        help="Also load attack plugins from this folder (repeatable). WAFMAP_PLUGINS does the same.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print a line for every request the browser makes.")
    parser.add_argument("--debug", action="store_true", help="Add the Python traceback to internal errors.")
    args = parser.parse_args(argv)

    token: Optional[str] = None
    if args.no_token and (args.container or args.desktop):
        sys.exit("--container and --desktop always use an access token; leave out --no-token.")
    if args.desktop:
        clash = [flag for flag, given in (("--container", args.container), ("--host", args.host is not None),
                                          ("--allow-remote", args.allow_remote)) if given]
        if clash:
            sys.exit(f"--desktop always listens on 127.0.0.1 only; leave out {', '.join(clash)}.")
        token = _read_desktop_token()
        _exit_when_stdin_closes()
        args.no_browser = True

    from . import plugins as plugin_loader

    plugin_loader.extra_dirs = list(args.plugins)
    missing = [d for d in plugin_loader.extra_plugin_dirs() if not os.path.isdir(d)]
    if missing:
        sys.exit(f"Plugin folder not found: {', '.join(missing)} (from --plugins or {plugin_loader.PLUGINS_ENV}).")
    if plugin_loader.extra_plugin_dirs():
        print("Also loading attack plugins from " + ", ".join(plugin_loader.extra_plugin_dirs()), file=sys.stderr)
    if sys.stderr.isatty():
        from . import updates

        line = updates.hint()
        if line:
            print(line, file=sys.stderr)

    if args.container:
        if args.host is not None:
            sys.exit("--container listens on every interface inside the container; leave out --host.")
        # Docker forwards the published port into the container, so listen on every interface. Keep the
        # localhost-only check (it stops DNS rebinding), and require a token printed at startup: the host
        # check can't stop a direct client if the port is published beyond 127.0.0.1.
        args.host, local, args.no_browser = "0.0.0.0", True, True
    else:
        args.host = args.host or "127.0.0.1"
        local = _is_loopback(args.host)
    if not local and not args.allow_remote:
        sys.exit(f"Refusing to listen on {args.host}: anyone who can reach it could use this machine to send "
                 "attack payloads and load. Use 127.0.0.1, or add --allow-remote if you mean it.")
    if not args.desktop and not args.no_token:
        # The token is the login (DK3): without it any program on this computer could drive the web UI.
        # Browsers can't, even without it: the host and Origin checks stop them.
        token = secrets.token_urlsafe(24)
    # --host 127.0.0.2 is this machine too: requests addressed to exactly that address are answered.
    app = create_app(allow_any_host=not local and args.allow_remote, token=token, assume_yes=args.yes,
                     cookie_samesite="Lax" if args.desktop else "Strict",
                     own_address=None if args.container else own_loopback_address(args.host))
    app.debug = args.debug
    if args.port is not None:
        ports = [args.port]
    else:
        ports = [0] if args.desktop else list(range(DEFAULT_PORT, LAST_PORT + 1))
    try:
        server, port = _bind_server(app, args.host, ports, verbose=args.verbose)
    except OSError as exc:
        if args.port is not None:
            sys.exit(f"Port {args.port} on {args.host} is not available ({exc.strerror or exc}). "
                     "Pick another with --port.")
        sys.exit(f"Ports {DEFAULT_PORT}-{LAST_PORT} on {args.host} are all in use. Pick a port with --port.")

    url = _browser_url(args.host, port)
    note = f" (port {DEFAULT_PORT} was in use)" if args.port is None and port != DEFAULT_PORT else ""
    if args.desktop:
        # The only line on stdout: the app waits for it. Everything else goes to stderr.
        print(json.dumps({"event": "ready", "protocol": DESKTOP_PROTOCOL, "port": port,
                          "engine": __version__, "cookie": token_cookie_name(token)}), flush=True)
    elif args.container:
        print(f"wafmap web UI running in the container on port {port}. If you published it with "
              f"-p 127.0.0.1:{port}:{port}, open http://127.0.0.1:{port}/?token={token} "
              "(the token is the login). Press Ctrl+C to stop.", flush=True)
    elif token:
        url = f"{url}/?token={token}"
        print(f"wafmap web UI running at {url}{note}\nThat address includes the access token, which is the login: "
              "open it as printed. Press Ctrl+C to stop.", flush=True)
    else:
        print(f"wafmap web UI running at {url}{note} with no access token. Press Ctrl+C to stop.", flush=True)
    if not local:
        login = ("Anyone who gets the address with its token" if token
                 else "It has no login: anyone who can reach it")
        print(f"Warning: the web UI is reachable on {args.host}. {login} can send attack payloads and load "
              "from this machine.", file=sys.stderr, flush=True)
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:  # pragma: no cover - no browser available is fine
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
