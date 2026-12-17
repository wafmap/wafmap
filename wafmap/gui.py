"""Web interface for wafmap (served by the `wafmap-gui` command)."""

from __future__ import annotations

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
    split_by_confidence,
)
from .rate_limiter import MAX_RPS, MAX_RUNTIME_SECONDS, RATE_LIMIT_USER_AGENT, test_rate_limiter
from .request_options import RequestOptionError, RequestOptions, build as build_request_options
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
      --plate: #0f1937;
      --plate-2: #142143;
      --line: #243156;
      --line-strong: #34426a;
      --text: #eef2f8;
      --muted: #9aa5c0;
      --faint: #7d88a8;
      --signal: #00DABC;
      --signal-hover: #3ee5cd;
      --on-signal: #080F26;
      /* Result colours: never teal or mint, so the brand never reads as a verdict. */
      --defense: #8fb0ff;
      --through: #e57a62;
      --unknown: #9aa5c0;
      --idle: #3a4566;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif;
      --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    html { background: var(--ink); scrollbar-gutter: stable; }  /* tabs don't shift when a scrollbar comes and goes */
    body {
      margin: 0;
      color: var(--text);
      font: 15px/1.5 var(--sans);
      -webkit-font-smoothing: antialiased;
    }
    .page { max-width: 1080px; margin: 0 auto; padding: 28px 24px 64px; }

    /* Masthead */
    .masthead {
      display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between;
      gap: 16px 32px; padding-bottom: 0; border-bottom: 1px solid var(--line);
    }
    .brand { padding-bottom: 12px; }
    .logo { margin: 0 0 0 -10px; line-height: 0; }
    .logo img { display: block; height: 56px; width: auto; }
    .tagline { margin: 2px 0 0; color: var(--muted); font-size: .92rem; }
    .tabs { display: flex; gap: 4px; }
    .tab {
      appearance: none; border: 0; background: none; color: var(--muted);
      font: 500 .95rem var(--sans); padding: 10px 14px 13px; cursor: pointer;
      border-bottom: 2px solid transparent; margin-bottom: -1px;
    }
    .tab:hover { color: var(--text); }
    .tab[aria-selected="true"] { color: var(--text); border-bottom-color: var(--signal); }

    /* Command bar */
    .pane { padding-top: 28px; }
    .pane[hidden] { display: none; }
    .intro { margin: 0 0 14px; color: var(--muted); max-width: 70ch; }
    form.command { display: grid; gap: 14px; }
    .bar {
      display: flex; align-items: stretch; background: var(--plate);
      border: 1px solid var(--line); border-radius: 10px; overflow: hidden;
    }
    .bar:focus-within { border-color: var(--signal); }
    .bar input {
      flex: 1; min-width: 0; border: 0; background: transparent; color: var(--text);
      font: 1.05rem var(--mono); padding: 15px 16px; outline: none;
    }
    .bar input::placeholder { color: var(--faint); }
    .run {
      appearance: none; border: 0; cursor: pointer; background: var(--signal); color: var(--on-signal);
      font: 600 .95rem var(--sans); padding: 0 22px; white-space: nowrap;
    }
    .run:hover { background: var(--signal-hover); }
    .run:disabled { cursor: progress; background: #0b5f58; color: #c9f5ee; }
    .run.stop { background: var(--plate-2); color: var(--text); box-shadow: inset 0 0 0 1px var(--line); }
    .run.stop:hover { box-shadow: inset 0 0 0 1px var(--signal); }
    .run.locked, .run.locked:hover { background: var(--plate-2); color: var(--faint); box-shadow: inset 0 0 0 1px var(--line); cursor: not-allowed; }
    .meter { height: 3px; border-radius: 2px; background: var(--line); overflow: hidden; }
    .meter i { display: block; height: 100%; width: 0; background: var(--signal); transition: width .35s linear; }
    .save { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; color: var(--muted); font-size: .82rem; }
    .save span { margin-right: 4px; }
    .options { display: flex; flex-wrap: wrap; gap: 12px 18px; align-items: flex-end; }
    .field { display: grid; gap: 5px; }
    .field label, .field .label { color: var(--muted); font-size: .8rem; }
    .field input, .field select {
      background: var(--plate); color: var(--text); border: 1px solid var(--line);
      border-radius: 7px; padding: 7px 9px; font: .9rem var(--sans); outline: none;
    }
    .field textarea {
      background: var(--plate); color: var(--text); border: 1px solid var(--line); border-radius: 7px;
      padding: 7px 9px; font: .85rem var(--mono); outline: none; resize: vertical; width: 100%; min-height: 2.6em;
    }
    .field input:focus, .field select:focus, .field textarea:focus { border-color: var(--signal); }
    .field.w-wide { flex: 1 1 100%; }
    .field .hint { color: var(--muted); font-size: .75rem; }
    .field.w-ua input { width: 260px; }
    .field.w-agent input { width: 420px; }  /* room for wafmap's own User-Agent in the placeholder */
    .field.w-num input { width: 92px; }
    .check { display: flex; gap: 9px; align-items: flex-start; cursor: pointer; padding: 6px 0; }
    .check input { accent-color: var(--signal); width: 16px; height: 16px; margin: 2px 0 0; }
    .check small { display: block; color: var(--muted); font-size: .8rem; }
    .check.consent { padding: 10px 12px; border: 1px solid var(--line); border-radius: 8px; background: #0b1430; }
    .check.consent b { font-weight: 600; }
    .evasion { border: 1px solid var(--line); border-radius: 8px; padding: 4px 12px 10px; }
    .evasion > .check b { font-weight: 600; }
    .evasion .options { margin-top: 8px; }
    .caution { color: var(--muted); font-size: .84rem; margin: 0; }
    .caution b { color: var(--text); font-weight: 600; }
    .cats { display: flex; flex-wrap: wrap; gap: 6px; }
    .cat { position: relative; }
    .cat input { position: absolute; opacity: 0; inset: 0; cursor: pointer; }
    .cat span {
      display: inline-block; border: 1px solid var(--line); border-radius: 6px;
      padding: 4px 10px; font: .84rem var(--sans); color: var(--muted);
    }
    .cat em { font-style: normal; color: var(--faint); margin-left: 3px; }
    .cat input:checked + span { border-color: var(--signal); color: var(--text); background: #0a2f3a; }
    .cat input:focus-visible + span { outline: 2px solid var(--signal); outline-offset: 2px; }
    details.more summary { cursor: pointer; color: var(--muted); font-size: .85rem; }
    details.more[open] summary { margin-bottom: 10px; }

    .status { min-height: 22px; font-size: .88rem; color: var(--muted); display: flex; gap: 8px; align-items: center; }
    .status::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; opacity: 0; }
    .status.busy::before { opacity: 1; background: var(--signal); animation: pulse 1s ease-in-out infinite; }
    .status.done::before { opacity: 1; background: var(--defense); }
    .status.fail { color: var(--through); }
    .status.fail::before { opacity: 1; }
    @keyframes pulse { 50% { opacity: .25; } }

    /* Results */
    .result { margin-top: 26px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 22px; }  /* minmax: a wide table scrolls in its box instead of widening the page */
    .result-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 12px 24px; }
    .result-head > div:first-child { display: grid; gap: 4px; max-width: 60ch; }
    .sub { color: var(--muted); font-size: .88rem; margin: 0; }
    .result[hidden] { display: none; }
    h2 { font-size: .95rem; font-weight: 600; margin: 0 0 10px; }
    .headline { font-size: 1.25rem; line-height: 1.35; margin: 0; max-width: 60ch; font-weight: 500; }
    .headline .k-defense { color: var(--defense); }
    .headline .k-through { color: var(--through); }
    .note { border-left: 3px solid var(--through); padding: 6px 12px; color: var(--text); background: #2a1a2a; border-radius: 0 6px 6px 0; font-size: .9rem; }

    .lanes { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
    .lane { padding: 14px 16px 16px; border-right: 1px solid var(--line); display: grid; align-content: start; gap: 10px; background: var(--plate); }
    .lane:last-child { border-right: 0; }
    .lane.empty { background: transparent; }
    .lane h3 { margin: 0; font-size: .8rem; font-weight: 500; color: var(--muted); }
    .vendors { display: flex; flex-direction: column; gap: 6px; }
    .vendor { font-size: 1.02rem; font-weight: 600; }
    .vendor.possible { font-weight: 400; color: var(--muted); }
    .vendor .via { display: block; font-size: .78rem; font-weight: 400; color: var(--muted); }
    .vendor.possible::after { content: " possible"; font-size: .75rem; border: 1px dashed var(--muted); border-radius: 4px; padding: 0 5px; margin-left: 6px; vertical-align: 2px; }
    .none { color: var(--faint); font-size: .9rem; }
    .verdict { margin-top: 4px; padding-top: 10px; border-top: 1px dashed var(--line); font-size: .85rem; display: grid; gap: 2px; }
    .verdict b { font-weight: 600; }
    .verdict span { color: var(--muted); }
    .is-defense { color: var(--defense); }
    .is-through { color: var(--through); }
    .is-unknown { color: var(--unknown); }

    dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: 6px 18px; margin: 0; font-size: .88rem; }
    dl.facts dt { color: var(--muted); grid-column: 1; }
    dl.facts dd { margin: 0; grid-column: 2; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
    dl.facts.mono dd { font-family: var(--mono); font-size: .84rem; }

    .table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: .87rem; }
    th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
    tbody tr:last-child td { border-bottom: 0; }
    th { font-weight: 500; color: var(--muted); background: var(--plate); position: sticky; top: 0; }
    td.mono { font-family: var(--mono); font-size: .82rem; overflow-wrap: anywhere; }
    td.muted { color: var(--muted); }
    .cve { display: block; color: var(--muted); font-size: .78rem; white-space: nowrap; }
    td.num { text-align: right; font-variant-numeric: tabular-nums; }
    tr.group-start td { border-top: 1px solid var(--line-strong); }
    .weak { color: var(--muted); font-size: .75rem; border: 1px solid var(--line); border-radius: 4px; padding: 0 5px; margin-left: 6px; }
    .tag { display: inline-block; font-size: .76rem; font-weight: 600; padding: 1px 8px; border-radius: 999px; white-space: nowrap; }
    .tag.blocked { background: #1a2654; color: var(--defense); }
    .tag.passed { background: #3a1f2a; color: var(--through); }
    .tag.error { background: #1b2545; color: var(--unknown); }
    tr.row-passed td:first-child { box-shadow: inset 3px 0 0 var(--through); }

    .split { display: flex; height: 12px; border-radius: 6px; overflow: hidden; background: var(--plate); }
    .split i { display: block; height: 100%; }
    .legend { display: flex; flex-wrap: wrap; gap: 6px 20px; font-size: .86rem; color: var(--muted); margin-top: 8px; }
    .legend b { color: var(--text); font-variant-numeric: tabular-nums; }
    .swatch { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 6px; }
    .filters { display: flex; gap: 6px; margin-bottom: 10px; flex-wrap: wrap; }
    .filters button, .save button {
      appearance: none; background: none; border: 1px solid var(--line); color: var(--muted);
      border-radius: 6px; padding: 4px 10px; font: .82rem var(--sans); cursor: pointer;
    }
    .filters button[aria-pressed="true"] { color: var(--text); border-color: var(--signal); }
    .save button:hover { color: var(--text); border-color: var(--signal); }

    .bars { display: grid; gap: 8px; }
    .bars .row { display: grid; grid-template-columns: 70px 1fr 60px; gap: 12px; align-items: center; font-size: .88rem; }
    .bars .code { font-family: var(--mono); }
    .bars .track { height: 10px; background: var(--plate); border-radius: 5px; overflow: hidden; }
    .bars .track i { display: block; height: 100%; }
    .bars .count { text-align: right; font-variant-numeric: tabular-nums; color: var(--muted); }
    .cols { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 28px; }

    :focus-visible { outline: 2px solid var(--signal); outline-offset: 2px; }
    .foot {
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px 24px;
      margin-top: 56px; padding-top: 14px; border-top: 1px solid var(--line);
      color: var(--faint); font-size: .82rem;
    }
    .foot a { color: var(--muted); text-underline-offset: 3px; }
    .foot a:hover { color: var(--text); }
    .bar input:focus-visible, .field input:focus-visible, .field select:focus-visible { outline: none; }

    @media (max-width: 820px) {
      .page { padding: 18px 14px 48px; }
      .lanes { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .lane:nth-child(2) { border-right: 0; }
      .lane:nth-child(-n+2) { border-bottom: 1px solid var(--line); }
      .cols { grid-template-columns: minmax(0, 1fr); }
      .tabs { width: 100%; overflow-x: auto; scrollbar-width: none; }
    }
    @media (max-width: 520px) {
      .lanes { grid-template-columns: minmax(0, 1fr); }
      .lane { border-right: 0; border-bottom: 1px solid var(--line); }
      .lane:last-child { border-bottom: 0; }
      .bar { flex-direction: column; }
      .run { padding: 12px; }
      .field.w-ua input { width: 100%; }
      .field.w-ua { flex: 1 1 100%; }
      .save button, .filters button { padding: 8px 12px; }
      /* Signature results become one card per payload: category and result, then the payload. */
      table.cards thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
      table.cards tr { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 3px 10px; padding: 10px 12px; border-bottom: 1px solid var(--line); }
      table.cards tbody tr:last-child { border-bottom: 0; }
      table.cards td { display: block; padding: 0; border: 0; }
      table.cards .c-cat { grid-row: 1; grid-column: 1; }
      table.cards .c-result { grid-row: 1; grid-column: 2; text-align: right; }
      table.cards .c-payload, table.cards .c-resp, table.cards .c-more { grid-column: 1 / -1; }
      table.cards .c-more { grid-row: auto; font-size: .82rem; color: var(--muted); }
      table.cards .c-resp { font-size: .78rem; }
      table.cards tr.row-passed td:first-child { box-shadow: none; }
      table.cards tr.row-passed { box-shadow: inset 3px 0 0 var(--through); }
    }
    @media (prefers-reduced-motion: reduce) {
      .status.busy::before { animation: none; }
      .meter i { transition: none; }
    }
  </style>
</head>
<body data-assume-yes="{{ASSUME_YES}}">
  <div class="page">
    <header class="masthead">
      <div class="brand">
        <h1 class="logo"><img src="/static/brand/wafmap-logo-dark.svg" alt="wafmap" width="249" height="56"></h1>
        <p class="tagline">Map the CDN, WAF and bot protection in front of a site.</p>
      </div>
      <nav class="tabs" role="tablist" aria-label="Commands">
        <button class="tab" role="tab" id="tab-discover" aria-controls="discover-pane" aria-selected="true">Discover</button>
        <button class="tab" role="tab" id="tab-test" aria-controls="test-pane" aria-selected="false" tabindex="-1">Signature gaps</button>
        <button class="tab" role="tab" id="tab-rate" aria-controls="rate-pane" aria-selected="false" tabindex="-1">Rate limits</button>
      </nav>
    </header>

    <main>
      <section id="discover-pane" class="pane" role="tabpanel" aria-labelledby="tab-discover">
        <p class="intro">Identifies vendors from one ordinary request plus DNS and IP ranges. Nothing that looks like an attack is sent unless you turn on the test request.</p>
        <form class="command" id="discover-form" novalidate>
          <div class="bar">
            <input id="discover-url" name="url" placeholder="testme.wafmap.com" autocomplete="url" spellcheck="false" aria-label="Target URL" required>
            <button class="run" type="submit">Run discover</button>
          </div>
          <div class="options">
            <label class="check">
              <input type="checkbox" id="discover-probe">
              <span>Send one test request with attack strings<small>Shows whether a WAF blocks. Only use it on sites you're authorised to test.</small></span>
            </label>
          </div>
          <details class="more">
            <summary>Request options</summary>
            <div class="options">
              <div class="field w-ua w-agent"><label for="discover-ua">User-Agent</label><input id="discover-ua" placeholder="{{GUI_USER_AGENT}}, random or your own"></div>
              <div class="field w-num"><label for="discover-timeout">Timeout (s)</label><input id="discover-timeout" type="number" min="1" max="120" value="5"></div>
              {{REQUEST_FIELDS:discover}}
            </div>
          </details>
          <div id="discover-status" class="status" role="status" aria-live="polite"></div>
        </form>
        <div id="discover-result" class="result" hidden></div>
      </section>

      <section id="test-pane" class="pane" role="tabpanel" aria-labelledby="tab-test" hidden>
        <p class="intro">Sends each attack payload and records whether it was blocked or got through. Payloads that get through are gaps in the WAF's signatures.</p>
        <form class="command" id="test-form" novalidate>
          <div class="bar">
            <input id="test-url" name="url" placeholder="testme.wafmap.com" autocomplete="url" spellcheck="false" aria-label="Target URL" required>
            <button class="run" type="submit">Run signature test</button>
          </div>
          <label class="check consent">
            <input type="checkbox" id="test-confirm" data-consent>
            <span><b>I'm authorised to send <span id="test-count">every attack payload</span><span id="test-evasion-count" hidden></span> to this site.</b><small>One normal request goes first; if it is already blocked, nothing else is sent. <span data-ask-again>Asked again before each run.</span></small></span>
          </label>
          <div class="field">
            <span class="label" id="cats-label">Categories (none picked runs all)</span>
            <div class="cats" id="test-cats" role="group" aria-labelledby="cats-label"><span class="none">Loading categories…</span></div>
          </div>
          <div class="field">
            <span class="label" id="places-label">Send each payload in (each one is a separate request)</span>
            <div class="cats" id="test-places" role="group" aria-labelledby="places-label">
              <label class="cat"><input type="checkbox" value="query" checked><span>Query string</span></label>
              <label class="cat"><input type="checkbox" value="form"><span>Form body</span></label>
              <label class="cat"><input type="checkbox" value="json"><span>JSON body</span></label>
              <label class="cat"><input type="checkbox" value="cookie"><span>Cookie</span></label>
              <label class="cat"><input type="checkbox" value="header"><span>Referer header</span></label>
            </div>
          </div>
          <div class="field evasion">
            <label class="check">
              <input type="checkbox" id="test-evasion" aria-controls="test-evasion-options" aria-expanded="false">
              <span><b>Evasion: also test encoded and reshaped versions of blocked payloads</b><small>Runs after the signature test, only on payloads the WAF confirmed blocking, and reports whether it still holds them.</small></span>
            </label>
            <div id="test-evasion-options" hidden>
              <div class="field">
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
            <summary>Request options</summary>
            <div class="options">
              <div class="field w-ua w-agent"><label for="test-ua">User-Agent</label><input id="test-ua" placeholder="{{GUI_USER_AGENT}}, random or your own"></div>
              <div class="field w-num"><label for="test-timeout">Timeout (s)</label><input id="test-timeout" type="number" min="1" max="120" value="5"></div>
              <div class="field w-num"><label for="test-delay">Delay (s)</label><input id="test-delay" type="number" min="0" max="10" step="0.5" value="0" title="Pause between payloads, for sites that rate-limit"></div>
              {{REQUEST_FIELDS:test}}
            </div>
          </details>
          <div id="test-status" class="status" role="status" aria-live="polite"></div>
          <div id="test-meter" class="meter" hidden><i></i></div>
        </form>
        <div id="test-result" class="result" hidden></div>
      </section>

      <section id="rate-pane" class="pane" role="tabpanel" aria-labelledby="tab-rate" hidden>
        <p class="intro">Sends a burst of requests at a fixed rate and reports whether, and when, the site starts limiting them (HTTP 429, a block page, or a 403 or 503 the first request did not get).</p>
        <form class="command" id="rate-form" novalidate>
          <div class="bar">
            <input id="rate-url" name="url" placeholder="testme.wafmap.com" autocomplete="url" spellcheck="false" aria-label="Target URL" required>
            <button class="run" type="submit">Run rate-limit test</button>
          </div>
          <div class="options">
            <div class="field w-num"><label for="rate-rps">Requests / s (max 50)</label><input id="rate-rps" type="number" min="1" max="50" value="10"></div>
            <div class="field w-num"><label for="rate-window">For (s, max 60)</label><input id="rate-window" type="number" min="1" max="60" value="5"></div>
            <div class="field"><label for="rate-method">Method</label><select id="rate-method"><option>GET</option><option>POST</option></select></div>
          </div>
          <details class="more">
            <summary>Request options</summary>
            <div class="options">
              <div class="field w-num"><label for="rate-concurrency">Workers</label><input id="rate-concurrency" type="number" min="1" max="100" placeholder="auto"></div>
              <div class="field w-num"><label for="rate-timeout">Timeout (s)</label><input id="rate-timeout" type="number" min="1" max="120" value="5"></div>
              {{REQUEST_FIELDS:rate}}
            </div>
          </details>
          <p class="caution"><b>Sends <span id="rate-total">50</span> requests</b> in <span id="rate-secs">5</span> s. That is real load on the target. One first request goes before them: if it is refused, nothing else is sent. A run stops after 60 s, or sooner once five responses in a row are limited, and every request identifies itself as wafmap.</p>
          <label class="check consent">
            <input type="checkbox" id="rate-confirm" data-consent>
            <span><b>I'm authorised to send this load to this site.</b><small><span data-ask-again>Asked again before each run.</span></small></span>
          </label>
          <div id="rate-status" class="status" role="status" aria-live="polite"></div>
          <div id="rate-meter" class="meter" hidden><i></i></div>
        </form>
        <div id="rate-result" class="result" hidden></div>
      </section>
    </main>
    <footer class="foot">
      <span>wafmap {{VERSION}}</span>
      <a href="{{WEBSITE_URL}}" target="_blank" rel="noopener noreferrer">wafmap.com</a>
    </footer>
  </div>

  <script>
    const qs = (s, root = document) => root.querySelector(s);
    const qsa = (s, root = document) => [...root.querySelectorAll(s)];
    // Started with --yes: the authorisation boxes start ticked and stay ticked between runs.
    const ASSUME_YES = document.body.dataset.assumeYes === "1";
    if (ASSUME_YES) qsa("[data-ask-again]").forEach((el) => { el.textContent = "Stays ticked between runs (started with --yes)."; });
    const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const plural = (n, one, many) => n + " " + (n === 1 ? one : (many || one + "s"));

    function setStatus(id, message, state) {
      const el = qs(id);
      el.className = "status " + (state || "");
      el.textContent = message;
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
    const running = {};     // form name -> id of its run in progress
    const lastResult = {};  // form name -> the result on screen, for the save buttons

    // The headline with the save buttons beside it, so they're reachable without scrolling past the table.
    const head = (headline, sub) => '<div class="result-head"><div><p class="headline">' + headline + "</p>" + (sub || "") + "</div><!--save--></div>";
    const catLabel = (name) => {
      const words = String(name || "").split("_").map((w) => ({ SQL: "SQL", XSS: "XSS", LDAP: "LDAP", HTTP: "HTTP", HTML: "HTML", XPATH: "XPath", LOG4SHELL: "Log4Shell" }[w.toUpperCase()] || w.toLowerCase()));
      return cap(words.join(" ")).replace(/\b(n)on browser/i, "$1on-browser").replace(/\b(s)erver side/i, "$1erver-side");
    };

    function saveBar(name) {
      return '<div class="save" role="group" aria-label="Save results">' +
        '<button type="button" data-save="html" data-for="' + name + '">HTML report</button>' +
        '<button type="button" data-save="json" data-for="' + name + '">JSON</button></div>';
    }

    // Shared runner: validation, busy state, progress, Stop, timing, errors.
    // With `job`, the run goes to the background and the page follows it; leaving the page stops it.
    function wire(name, label, build, render, job) {
      const form = qs("#" + name + "-form");
      const btn = qs(".run", form);
      const idle = btn.textContent;
      const meter = qs("#" + name + "-meter");
      const consent = qs("[data-consent]", form);
      // Run looks unavailable until the authorisation box is ticked; pressing it anyway says why.
      const syncLock = () => btn.classList.toggle("locked", !!consent && !consent.checked && !running[name]);
      if (consent) { consent.checked = consent.checked || ASSUME_YES; consent.addEventListener("change", syncLock); syncLock(); }
      const status = (message, state) => setStatus("#" + name + "-status", message, state);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (running[name]) {  // The button reads Stop while a run is going.
          btn.disabled = true; btn.textContent = "Stopping…";
          status("Stopping. Nothing more will be sent.", "busy");
          fetch("/api/jobs/" + running[name] + "/stop", { method: "POST" }).catch(() => {});
          return;
        }
        const target = qs("#" + name + "-url").value.trim();
        if (!target) {
          qs("#" + name + "-url").focus();
          return status("Enter a target URL or hostname.", "fail");
        }
        const body = build(target);
        if (!body) return;  // build() has already said what to fix.
        btn.classList.remove("locked");
        btn.disabled = true; btn.textContent = "Running…";
        status("Running " + label + " against " + target + "…", "busy");
        const started = performance.now();
        const secs = () => { const t = (performance.now() - started) / 1000; return t < 0.1 ? "under 0.1" : t.toFixed(1); };
        const out = qs("#" + name + "-result");
        try {
          let data, stopped = false;
          if (job) {
            let run = await postJSON("/api/jobs", { command: job.command, ...body });
            running[name] = run.id;
            btn.disabled = false; btn.textContent = "Stop"; btn.classList.add("stop");
            meter.hidden = false;
            while (run.state === "running") {
              meter.firstElementChild.style.width = (run.total ? Math.min(100, (run.done / run.total) * 100) : 0) + "%";
              if (!btn.disabled) status(job.progress(run), "busy");
              await sleep(400);
              run = await getJSON("/api/jobs/" + run.id);
            }
            if (run.state === "failed") throw new Error(run.error || "The run failed.");
            data = run.result;
            stopped = run.state === "stopped";
          } else {
            data = await postJSON("/api/" + name, body);
          }
          lastResult[name] = data;
          out.innerHTML = render(data).replace("<!--save-->", saveBar(name));
          out.hidden = false;
          status(stopped ? "Stopped after " + secs() + " s. Showing what came back before the stop."
                         : cap(label) + " finished in " + secs() + " s.", "done");
        } catch (err) {
          out.hidden = true;  // Don't leave an older run's results looking current.
          status(cap(label) + " failed: " + err.message, "fail");
        } finally {
          delete running[name];
          if (meter) meter.hidden = true;  // Discover has no progress bar.
          btn.disabled = false; btn.textContent = idle; btn.classList.remove("stop");
          syncLock();
        }
      });
    }
    // Closing or leaving the page stops its runs at once (the server also stops runs nobody follows).
    addEventListener("pagehide", () => Object.values(running).forEach((id) => navigator.sendBeacon("/api/jobs/" + id + "/stop")));

    document.addEventListener("click", async (event) => {
      const button = event.target.closest("[data-save]");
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
    const num = (id, fallback) => Number(qs(id).value || fallback);

    // Tabs
    const tabs = qsa(".tab");
    function selectTab(tab) {
      tabs.forEach((t) => {
        const on = t === tab;
        t.setAttribute("aria-selected", on);
        t.tabIndex = on ? 0 : -1;
        qs("#" + t.getAttribute("aria-controls")).hidden = !on;
      });
      qs("#" + tab.getAttribute("aria-controls") + " .bar input").focus({ preventScroll: true });
    }
    tabs.forEach((tab, i) => {
      tab.addEventListener("click", () => selectTab(tab));
      tab.addEventListener("keydown", (e) => {
        const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
        if (!step) return;
        const next = tabs[(i + step + tabs.length) % tabs.length];
        selectTab(next); next.focus();
      });
    });

    // ---- Discover ----
    const LANES = [["cdn", "CDN / edge"], ["waf", "WAF"], ["bot", "Bot protection"], ["other", "Other"]];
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
      const wafDetail = waf.state === "not_run"
        ? "Turn on the test request to check whether anything blocks."
        : (waf.detail || "");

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

      const lanesHtml = LANES.map(([k, label]) => {
        const items = lanes[k];
        const list = items.length
          ? items.map((v) => {
              const info = ev[v.name] || {};
              const via = info.redirect_only && (info.hosts || []).length
                ? '<small class="via">only on redirect from ' + esc(info.hosts.join(", ")) + "</small>" : "";
              return '<div class="vendor' + (v.possible ? " possible" : "") + '">' + esc(v.name) + via + "</div>";
            }).join("")
          : '<div class="none">None seen</div>';
        const verdict = k === "waf"
          ? '<div class="verdict"><b class="' + wafCls + '">' + esc(wafText) + "</b><span>" + esc(wafDetail) + "</span></div>"
          : "";
        return '<div class="lane' + (items.length || k === "waf" ? "" : " empty") + '"><h3>' + label + '</h3><div class="vendors">' + list + "</div>" + verdict + "</div>";
      }).join("");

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
          (i === 0 ? '<td rowspan="' + items.length + '"><b>' + esc(vendor) + '</b><br><span class="' + (info.confidence === "possible" ? "is-unknown" : "") + '" style="font-size:.8rem;color:var(--muted)">' + esc(info.confidence || "confirmed") + "</span></td>" : "") +
          '<td class="muted">' + esc(SOURCE[item.source] || item.source || "") +
            (item.host && item.host !== finalHost ? '<br><small>on ' + esc(item.host) + "</small>" : "") + "</td>" +
          "<td>" + esc(item.header) + "</td>" +
          '<td class="mono">' + esc(item.value) + (item.weight === "weak" ? '<span class="weak">weak</span>' : "") + "</td></tr>");
      }).join("");

      return (data.error ? '<div class="note">' + esc(data.error) + " Results come from DNS and IP evidence only.</div>" : "") +
        (data.dns_note ? '<div class="note">' + esc(data.dns_note) + "</div>" : "") +
        head(headline) +
        '<div class="lanes">' + lanesHtml + "</div>" +
        '<div><h2>Evidence</h2>' +
        (rows ? '<div class="table-wrap"><table><thead><tr><th>Vendor</th><th>Source</th><th>Signal</th><th>Value</th></tr></thead><tbody>' + rows + "</tbody></table></div>"
              : '<p class="none">No header, cookie, DNS or IP signal matched a known vendor.</p>') +
        '</div><div><h2>Request</h2><dl class="facts mono">' + facts + "</dl></div>" + testResponse(waf.response);
    }

    // The --probe request's response, so a block page wafmap doesn't know can still be read.
    function testResponse(test) {
      if (!test) return "";
      const headers = Object.entries(test.headers || {}).map(([k, v]) => "<dt>" + esc(k) + "</dt><dd>" + esc(v) + "</dd>").join("");
      return '<details class="more"><summary>Test request response (HTTP ' + esc(test.status_code) + ")</summary>" +
        '<dl class="facts mono" style="margin-top:10px">' + headers + "</dl>" +
        '<p style="color:var(--muted);font-size:.85rem;margin:14px 0 4px">Page text (' + esc(test.body_chars) + " characters of body). Block pages often name the product or carry a support or incident ID.</p>" +
        '<pre class="mono" style="white-space:pre-wrap;margin:0;font-size:.85rem">' + esc(test.body_text || "(no text)") + "</pre></details>";
    }

    // Extra headers, cookies and proxy from a tab's Request options.
    const reqOpts = (p) => ({
      headers: qs("#" + p + "-headers").value, cookie: qs("#" + p + "-cookie").value.trim(), proxy: qs("#" + p + "-proxy").value.trim(),
    });
    // What a result says was sent: wafmap's own TLS fingerprint, then names only, never values.
    const optFacts = (d) => [
      d.client_ja4 ? ["TLS fingerprint", d.client_ja4 + " (JA4" + (d.proxy ? "; a proxy that opens its own TLS connection shows the site its own)" : ")")] : null,
      (d.extra_headers || []).length ? ["Extra headers", d.extra_headers.join(", ") + " (values not shown)"] : null,
      (d.cookies || []).length ? ["Cookies", d.cookies.join(", ") + " (values not shown)"] : null,
      d.proxy ? ["Proxy", d.proxy] : null,
    ].filter(Boolean);

    wire("discover", "discover", (url) => ({
      url, user_agent: qs("#discover-ua").value.trim(), timeout: num("#discover-timeout", 5), probe: qs("#discover-probe").checked,
      ...reqOpts("discover"),
    }), renderDiscover);

    // ---- Signature gaps ----
    let testRows = [];
    const STATUS = { BLOCKED: ["blocked", "Blocked"], PASSED: ["passed", "Got through"],
                     RATE_LIMITED: ["error", "Rate limited"], ERROR: ["error", "No answer"] };

    const PLACES = { query: "Query string", form: "Form body", json: "JSON body", cookie: "Cookie", header: "Referer header", path: "URL path", multipart: "Multipart upload" };
    const placeName = (p) => String(p || "query").startsWith("header:") ? String(p).slice(7) + " header" : (PLACES[p] || p);
    let testPlaced = false;

    function testTable(filter) {
      const rows = testRows.filter((r) => filter === "all" || r.status === filter);
      if (!rows.length) return '<p class="none">No payloads in this view.</p>';
      // Control characters in a payload (a CRLF, say) are shown escaped, so the row reads as what was sent.
      const shown = (p) => String(p ?? "").replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
      return '<div class="table-wrap"><table class="cards"><thead><tr><th>Result</th><th>Category</th><th>Payload</th>' + (testPlaced ? "<th>Sent in</th>" : "") + '<th>Response</th></tr></thead><tbody>' +
        rows.map((r) => {
          const [cls, text] = STATUS[r.status] || ["error", r.status || "Error"];
          const app = r.reached_app ? ' <span style="color:var(--through)">reached the app</span>' : "";
          const code = r.http_code ? "HTTP " + r.http_code : "";
          const why = r.reason && r.reason !== code ? r.reason : "";  // only when it says more than the status
          return '<tr class="row-' + cls + '"><td class="c-result"><span class="tag ' + cls + '">' + text + "</span>" + app +
            '</td><td class="c-cat" title="' + esc(r.cwe) + '">' + esc(catLabel(r.category)) +
            (r.cve ? String(r.cve).split(", ").map((c) => '<span class="cve">' + esc(c) + "</span>").join("") : "") +
            '</td><td class="mono c-payload">' + esc(shown(r.payload_raw || r.payload_display)) +
            (testPlaced ? '</td><td class="c-cat c-more">' + esc(placeName(r.placement)) : "") +
            '</td><td class="muted c-resp">' + esc(code) + (why ? (code ? "<br>" : "") + esc(why) : "") + "</td></tr>";
        }).join("") + "</tbody></table></div>";
    }

    function renderTest(data) {
      const s = data.summary || {};
      // What got through comes first: those rows are the findings.
      const RANK = { PASSED: 0, BLOCKED: 1, RATE_LIMITED: 2, ERROR: 3 };
      testRows = (data.results || []).map((r, i) => [r, i])
        .sort((a, b) => ((RANK[a[0].status] ?? 9) - (RANK[b[0].status] ?? 9)) || a[1] - b[1]).map(([r]) => r);
      testPlaced = new Set(testRows.map((r) => r.placement || "query")).size > 1;
      // The server sorts JSON keys, so put placements back in their usual order.
      const ORDER = ["query", "form", "json", "cookie", "header"];
      const rank = ([p]) => (ORDER.includes(p) ? ORDER.indexOf(p) : ORDER.length);
      const by = Object.entries(s.by_placement || {}).sort((a, b) => rank(a) - rank(b) || a[0].localeCompare(b[0]));
      const skipped = Object.entries(data.skipped_placements || {}).sort((a, b) => rank(a) - rank(b));
      // Only a comparison when the same payloads were sent in several places.
      const placeTable = ((data.placements || []).length > 1 && by.length) || skipped.length
        ? '<div><h3 style="margin:0 0 8px;font-size:.95rem">By placement</h3><div class="table-wrap"><table class="cards"><thead><tr><th>Sent in</th><th>Blocked</th><th>Share</th></tr></thead><tbody>' +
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
          ? '<span class="k-through">' + esc(s.passed) + " of " + plural(s.usable, "payload") + " got through.</span> " + esc(s.blocked) + (s.blocked === 1 ? " was" : " were") + " blocked."
          : s.dropped && s.confirmed_blocked === 0
            ? '<span class="is-unknown">No payload got through, but none of the ' + esc(s.blocked) + " blocks is confirmed: each was a dropped connection.</span>"
          : '<span class="k-defense">All ' + plural(s.blocked, "payload") + " that got a response were blocked" + (s.dropped ? "; " + esc(s.dropped) + " of them only by a dropped connection" : "") + ".</span>";
      if (s.reached_app) headline += ' <span class="k-through">' + plural(s.reached_app, "payload") + " reached the app and caused an error: it may be vulnerable.</span>";
      if (s.dropped) headline += " " + esc(s.dropped) + " of the blocked payloads got no response while the site still answered a normal request: some WAFs block this way, so they count as possibly blocked and coverage leaves them out.";
      const cov = "confirmed_coverage" in s ? s.confirmed_coverage : s.coverage;
      const waits = data.rate_limit_waits || {};
      const notes = (data.stopped ? '<p class="note">' + esc(data.stopped) + "</p>" : "") +
        (waits.count ? '<p style="color:var(--muted);font-size:.85rem;margin:0">Waited ' + esc(waits.seconds) + " s for the site's rate limit (" + (waits.count === 1 ? "once" : esc(waits.count) + " times") + "), then sent those payloads again.</p>" : "") +
        (optFacts(data).length ? '<dl class="facts mono">' + optFacts(data).map(([k, v]) => "<dt>" + k + "</dt><dd>" + esc(v) + "</dd>").join("") + "</dl>" : "");
      const sub = '<p class="sub">The normal request got HTTP ' + esc((data.baseline || {}).status_code) + ". A payload counts as blocked when it gets a block page, or a blocking status the normal request did not.</p>";
      const filters = [["all", "All", total], ["PASSED", "Got through", s.passed], ["BLOCKED", "Blocked", s.blocked], ["ERROR", "No answer", s.errors], ["RATE_LIMITED", "Rate limited", s.rate_limited]]
        .filter(([k, , n], i) => i < 3 || n)
        .map(([k, l, n], i) => '<button type="button" data-filter="' + k + '" aria-pressed="' + (i === 0) + '">' + l + " (" + (n || 0) + ")</button>").join("");
      return head(headline, sub) + notes +
        '<div><div class="split" role="img" aria-label="' + esc(s.blocked) + " blocked, " + esc(s.passed) + " got through, " + esc(s.errors) + ' errors">' +
          '<i style="width:' + pct(s.blocked) + '%;background:var(--defense)"></i><i style="width:' + pct(s.passed) + '%;background:var(--through)"></i><i style="width:' + pct(other) + '%;background:var(--idle)"></i></div>' +
          '<div class="legend"><span><i class="swatch" style="background:var(--defense)"></i>Blocked <b>' + esc(s.blocked) + "</b>" + (s.dropped ? " (" + esc(s.confirmed_blocked) + " confirmed, " + esc(s.dropped) + " possibly)" : "") + "</span>" +
          '<span><i class="swatch" style="background:var(--through)"></i>Got through <b>' + esc(s.passed) + "</b></span>" +
          '<span><i class="swatch" style="background:var(--idle)"></i>No answer or rate limited <b>' + esc(other) + "</b></span>" +
          "<span>Coverage <b>" + esc(cov ? String(cov).toLowerCase() : "not measured") + "</b>" +
            (cov && s.usable < s.planned ? " (based on " + esc(s.usable) + " of " + esc(s.planned) + " payloads)" : "") + "</span></div></div>" +
        placeTable +
        '<div><div class="filters" role="group" aria-label="Filter results">' + filters + '</div><div id="test-table">' + testTable("all") + "</div></div>" +
        renderEvasion(data);
    }

    // ---- Evasion (signatures --evasion): the second phase, shown under the signature results ----
    function renderEvasion(data) {
      const ev = data.evasion, view = data.evasion_view || {};
      if (!ev) return "";
      const title = '<h2 style="margin:0 0 4px">Evasion</h2><p class="sub" style="margin-bottom:12px">Encoded and reshaped versions of payloads the WAF confirmed blocking. Held: still blocked. Got through: the WAF let the reshaped version pass.</p>';
      if (ev.not_run) return '<div>' + title + '<p class="note">Not run: ' + esc(ev.not_run) + "</p></div>";
      const s = ev.summary || {};
      const cls = { through: "k-through", defense: "k-defense" }[view.kind] || "is-unknown";
      const other = (s.errors || 0) + (s.rate_limited || 0);
      const sent = s.variants_sent || 0;
      const pct = (n) => (sent ? (n / sent) * 100 : 0);
      const notes = (view.resilience ? '<p class="sub">' + esc(view.resilience) + (s.judged ? "" : "; too few variants to judge") + ".</p>" : "") +
        (s.reached_app ? '<p class="note">' + esc(plural(s.reached_app, "variant")) + " reached the app and caused an error in the response.</p>" : "") +
        (ev.stopped ? '<p class="note">' + esc(ev.stopped) + "</p>" : "");
      const WORD = { held: ["blocked", "Held"], got_through: ["passed", "Got through"] };
      const shown = (p) => String(p ?? "").replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
      const RANK = { got_through: 0, held: 2 };
      const rows = (ev.rows || []).map((r, i) => [r, i]).sort((a, b) => ((RANK[a[0].result] ?? 1) - (RANK[b[0].result] ?? 1)) || a[1] - b[1]);
      const table = rows.length ? '<div class="table-wrap"><table class="cards"><thead><tr><th>Result</th><th>Category</th><th>Technique</th><th>Sent in</th><th>Sent as</th><th>Response</th></tr></thead><tbody>' +
        rows.map(([r, i]) => {
          const [tag, text] = r.dropped ? ["blocked", "Possibly held"] : WORD[r.result] || STATUS[r.status] || ["error", r.status || "Error"];
          const code = r.http_code ? "HTTP " + r.http_code : "";
          const why = r.result == null && r.reason && r.reason !== code ? r.reason : "";
          return '<tr class="row-' + tag + '"><td class="c-result"><span class="tag ' + tag + '">' + text + "</span>" +
            (r.reached_app ? ' <span style="color:var(--through)">reached the app</span>' : "") +
            '</td><td class="c-cat">' + esc(catLabel(r.category)) + '<br><span class="muted">' + esc(r.id) + "</span>" +
            '</td><td class="c-cat c-more">' + esc(catLabel(r.technique)) + ' <span class="muted">' + esc(r.variant_id) + "</span>" +
            '</td><td class="c-cat c-more">' + esc((view.sent_in || [])[i] || placeName(r.placement)) +
            '</td><td class="mono c-payload">' + esc(shown(r.wire_value)) +
            '</td><td class="muted c-resp">' + esc(code) + (why ? (code ? "<br>" : "") + esc(why) : "") + "</td></tr>";
        }).join("") + "</tbody></table></div>" : '<p class="none">No variant was sent.</p>';
      const facts = [["Controls", plural(s.controls || 0, "blocked payload")],
                     ["Variants", sent + " sent of " + (s.variants_planned || 0)],
                     ["Requests", String(ev.sent_requests || 0)]];
      if ((ev.techniques || []).length) facts.push(["Techniques", ev.techniques.map((t) => catLabel(t.name)).join(", ")]);
      const evWaits = ev.rate_limit_waits || {};
      if (evWaits.count) facts.push(["Waited", evWaits.seconds + " s for the site's rate limit (" + (evWaits.count === 1 ? "once" : evWaits.count + " times") + ")"]);
      // Why variants were skipped, grouped, under the count: a second <dd> for each reason.
      const why = (view.skipped || []).map((g) => '<dd><span class="muted">' + esc(g.count) + " × </span>" + esc(g.reason) + "</dd>").join("");
      if ((ev.skipped_variants || []).length) facts.push(["Skipped", plural(ev.skipped_variants.length, "variant") + (why ? "" : " (the JSON report lists why)"), why]);
      return '<div>' + title + '<p class="headline"><span class="' + cls + '">' + esc(view.headline || "") + "</span></p>" + notes +
        '<div style="margin-top:12px"><div class="split" role="img" aria-label="' + esc(s.held) + " held, " + esc(s.got_through) + " got through, " + esc(other) + ' no answer">' +
          '<i style="width:' + pct(s.held || 0) + '%;background:var(--defense)"></i><i style="width:' + pct(s.got_through || 0) + '%;background:var(--through)"></i><i style="width:' + pct(other) + '%;background:var(--idle)"></i></div>' +
          '<div class="legend"><span><i class="swatch" style="background:var(--defense)"></i>Held <b>' + esc(s.held || 0) + "</b></span>" +
          '<span><i class="swatch" style="background:var(--through)"></i>Got through <b>' + esc(s.got_through || 0) + "</b></span>" +
          '<span><i class="swatch" style="background:var(--idle)"></i>No answer or rate limited <b>' + esc(other) + "</b></span></div></div>" +
        '<div style="margin-top:16px">' + table + "</div>" +
        '<dl class="facts mono" style="margin-top:16px">' + facts.map(([k, v, more]) => "<dt>" + k + "</dt><dd>" + esc(v) + "</dd>" + (more || "")).join("") + "</dl></div>";
    }

    qs("#test-result").addEventListener("click", (e) => {
      const b = e.target.closest("[data-filter]");
      if (!b) return;
      qsa("[data-filter]", qs("#test-result")).forEach((x) => x.setAttribute("aria-pressed", x === b));
      qs("#test-table").innerHTML = testTable(b.dataset.filter);
    });

    let catalog = [];
    function updateTestCount() {
      const picked = qsa("#test-cats input:checked").map((i) => i.value);
      const pool = picked.length ? catalog.filter((c) => picked.includes(c.name)) : catalog;
      const places = Math.max(1, testPlaces().length);
      qs("#test-count").textContent = catalog.length
        ? plural(pool.reduce((n, c) => n + c.payloads * (c.movable ? places : 1), 0), places > 1 ? "attack request" : "attack payload")
        : "every attack payload";
      const evOn = qs("#test-evasion").checked;
      qs("#test-evasion-count").hidden = !evOn;
      qs("#test-evasion-count").textContent = evOn ? ", and up to " + plural(num("#test-evasion-max", 500), "more request") + " for Evasion," : "";
    }
    qs("#test-evasion").addEventListener("change", (e) => {
      qs("#test-evasion-options").hidden = !e.target.checked;
      e.target.setAttribute("aria-expanded", e.target.checked);
      updateTestCount();
    });
    qs("#test-evasion-max").addEventListener("input", updateTestCount);
    const testPlaces = () => qsa("#test-places input:checked").map((i) => i.value);
    qs("#test-places").addEventListener("change", updateTestCount);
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
    qs("#test-cats").addEventListener("change", updateTestCount);

    wire("test", "signature test", (url) => {
      const confirmBox = qs("#test-confirm");
      if (!confirmBox.checked) {
        confirmBox.focus();
        setStatus("#test-status", "Tick the box to confirm you're authorised to send attack payloads. Nothing was sent.", "fail");
        return null;
      }
      if (!ASSUME_YES) confirmBox.checked = false;  // Ask again for the next run.
      return {
        url, user_agent: qs("#test-ua").value.trim(), timeout: num("#test-timeout", 5), delay: num("#test-delay", 0),
        only: qsa("#test-cats input:checked").map((i) => i.value).join(","), sort_by: "status",
        placements: testPlaces().length ? testPlaces() : ["query"],
        ...(qs("#test-evasion").checked ? {
          evasion: true, evasion_controls: qs("#test-evasion-controls").value,
          max_evasion_requests: num("#test-evasion-max", 500),
          techniques: qsa("#test-techniques input:checked").map((i) => i.value).join(","),
        } : {}),
        ...reqOpts("test"), confirmed: true,
      };
    }, renderTest, { command: "test", progress: (run) => {
      const what = run.phase === "evasion" ? "Evasion: sent " : "Sent ";
      const unit = run.phase === "evasion" ? "request" : "attack request";
      return run.waiting
        ? "Rate limited: waiting " + Math.round(run.waiting) + " s, as the site asked. " + what + run.done + " of " + plural(run.total, unit) + " so far."
        : what + run.done + " of " + plural(run.total, unit) + "…";
    } });

    // ---- Rate limits ----
    function updateRateTotal() {
      qs("#rate-total").textContent = num("#rate-rps", 10) * num("#rate-window", 5);
      qs("#rate-secs").textContent = num("#rate-window", 5);
    }
    ["#rate-rps", "#rate-window"].forEach((id) => qs(id).addEventListener("input", updateRateTotal));

    function codeColor(code, limited) {
      const c = Number(code);
      if (c === 429 || limited.includes("HTTP " + code)) return "var(--defense)";
      if (c >= 200 && c < 400) return "var(--through)";
      if (c >= 400) return "#b4bdd6";
      return "var(--idle)";
    }

    function renderRate(data) {
      const s = data.summary || {};
      const total = s.total_requests || 0;
      const limitedBy = Object.entries(s.limited_by || {});
      const limitedKinds = limitedBy.map(([k]) => k);
      let headline, sub = "";
      if (s.all_failed) {
        headline = '<span class="is-unknown">Nothing measured.</span> All ' + esc(s.responses_received) + " requests failed or timed out.";
      } else if (s.rate_limit_detected) {
        const from = s.limited_from_request;
        headline = from
          ? '<span class="k-defense">Rate limited from request ' + esc(from) + ",</span> about " + Number(s.limited_after_seconds || 0).toFixed(1) + " s in."
          : '<span class="k-defense">Rate limiting detected.</span>';
        const kinds = limitedBy.length === 1 ? ", all " + limitedBy[0][0] : ": " + limitedBy.map(([k, n]) => n + " x " + k).join(", ");
        sub = '<p class="sub">' + (from && !s.estimated_limit ? "About " + esc(from) + " requests got through first, counting the first one. " : "") +
          esc(s.rate_limited_requests || 0) + " of " + plural(s.responses_received || 0, "response") + (s.rate_limited_requests === 1 ? " was" : " were") + " limited" + esc(kinds) + ".</p>";
      } else if (s.stopped_by_user) {
        headline = '<span class="k-through">No rate limiting at ' + esc(s.rps) + " requests per second in the " + Number(s.duration_seconds || 0).toFixed(1) + " s before you stopped.</span> The full run might have shown more.";
      } else {
        headline = '<span class="k-through">No rate limiting at ' + esc(s.rps) + " requests per second over " + esc(s.window_seconds) + " s.</span> A limit may still exist at a higher rate or over a longer time.";
      }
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
        ["Rate", s.throughput_rps + " req/s (target " + s.rps + ")"],
        ["Duration", Number(s.duration_seconds || 0).toFixed(1) + " s"],
        ["Workers", s.worker_threads],
        ["User-Agent", s.user_agent],
        ...optFacts(data),
      ].map(([k, v]) => "<dt>" + k + "</dt><dd>" + esc(v) + "</dd>").join("");
      const notes = [
        s.rate_limit_detected && s.limited_note ? s.limited_note : "",
        s.errors_from_request && !s.all_failed ? "Requests started failing from request " + s.errors_from_request + ". The site may be dropping connections to limit you, or it is overloaded." : "",
        s.stopped_by_user ? "Stopped by you: " + s.requests_sent + " of " + total + " requests were sent." : "",
        s.stopped_after_rate_limiting ? "Stopped early: " + s.stop_after_consecutive_limited + " limited responses in a row, so " + s.requests_sent + " of " + total + " planned requests were sent." : "",
        s.stopped_at_time_limit ? "Stopped at the " + s.max_runtime_seconds + " s time limit: " + s.requests_sent + " of " + total + " requests were sent. Results cover the responses received before the stop." : "",
      ].filter(Boolean).map((t) => '<div class="note">' + esc(t) + "</div>").join("");
      const estimate = s.estimated_limit
        ? '<dl class="facts"><dt>Estimated limit</dt><dd><b>' + esc(s.estimated_limit) + ".</b>" +
          (s.estimate_note ? '<br><span style="color:var(--muted)">' + esc(s.estimate_note) + "</span>" : "") + "</dd></dl>"
        : "";
      return head(headline, sub) + estimate + notes +
        '<div class="cols"><div><h2>Responses by status</h2><div class="bars">' + (bars || '<p class="none">No responses.</p>') + "</div>" +
        (advertised.length ? '<h2 style="margin-top:20px">Rate-limit headers</h2><p style="color:var(--muted);font-size:.85rem;margin:0 0 6px">What the site advertises. A limit here is not proof it was enforced.</p><dl class="facts mono">' +
          advertised.map(([k, v]) => "<dt>" + esc(k) + "</dt><dd>" + esc(v.first === v.last ? v.first : v.first + " then " + v.last) + "</dd>").join("") + "</dl>" : "") +
        '</div><div><h2>Run</h2><dl class="facts">' + facts + "</dl></div></div>";
    }

    wire("rate", "rate-limit test", (url) => {
      const windowSecs = num("#rate-window", 5);
      if (windowSecs < 1 || windowSecs > 60) {
        qs("#rate-window").focus();
        setStatus("#rate-status", "Set For (s) between 1 and 60.", "fail");
        return null;
      }
      const rps = num("#rate-rps", 10);
      if (rps < 1 || rps > 50) {
        qs("#rate-rps").focus();
        setStatus("#rate-status", "Set Requests / s between 1 and 50.", "fail");
        return null;
      }
      const confirmBox = qs("#rate-confirm");
      if (!confirmBox.checked) {
        confirmBox.focus();
        setStatus("#rate-status", "Tick the box to confirm you're authorised to send this load. Nothing was sent.", "fail");
        return null;
      }
      if (!ASSUME_YES) confirmBox.checked = false;  // Ask again for the next run.
      const c = qs("#rate-concurrency").value.trim();
      return {
        url, method: qs("#rate-method").value, rps, window: windowSecs,
        timeout: num("#rate-timeout", 5), concurrency: c ? Number(c) : null,
        ...reqOpts("rate"), confirmed: true,
      };
    }, renderRate, { command: "rate-limit", progress: (run) => "Sent " + run.done + " of " + plural(run.total, "request") + "…" });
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
    if not url.startswith(("http://", "https://")):
        return f"https://{url}"
    return url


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


def run_discover(payload: Dict[str, Any]) -> Dict[str, Any]:
    url = normalize_url(str(payload.get("url", "")).strip())
    timeout = int(payload.get("timeout") or DEFAULT_TIMEOUT)
    user_agent = resolve_user_agent(payload.get("user_agent"))

    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})
    options = request_options("discover", payload)
    options.apply(session, url)
    probe = str(payload.get("probe", "")).lower() in {"1", "true", "yes", "on"}
    found = run_discovery(url, session=session, timeout=timeout, probe=probe)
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


_REQUEST_FIELDS = """<div class="field w-wide"><label for="{p}-headers">Extra headers</label><textarea id="{p}-headers" rows="2" spellcheck="false" autocomplete="off" placeholder="Authorization: Bearer ...&#10;X-Api-Key: ..."></textarea><span class="hint">One per line, as Name: value. Sent only to the target's host. Values are not saved in reports.</span></div>
              <div class="field w-ua"><label for="{p}-cookie">Cookies</label><input id="{p}-cookie" spellcheck="false" autocomplete="off" placeholder="session=...; theme=dark"></div>
              <div class="field w-ua"><label for="{p}-proxy">Proxy</label><input id="{p}-proxy" spellcheck="false" autocomplete="off" placeholder="http://127.0.0.1:8080 (Burp, ZAP)"></div>"""


def page_html(assume_yes: bool = False) -> str:
    page = (HTML_PAGE.replace("{{GUI_USER_AGENT}}", GUI_USER_AGENT).replace("{{VERSION}}", __version__)
            .replace("{{WEBSITE_URL}}", WEBSITE_URL))
    page = page.replace("{{ASSUME_YES}}", "1" if assume_yes else "")
    for prefix in ("discover", "test", "rate"):
        page = page.replace("{{REQUEST_FIELDS:" + prefix + "}}", _REQUEST_FIELDS.replace("{p}", prefix))
    return page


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
    timeout = int(payload.get("timeout") or DEFAULT_TIMEOUT)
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
        "stopped": (run["stopped"] or "").replace(
            sigtest.RATE_LIMIT_HINT, "Set a Delay under Request options to stay under the site's rate limit.") or None,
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
    return result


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
        rps=int(payload.get("rps") or 10),
        window=int(payload.get("window") or 5),
        timeout=int(payload.get("timeout") or DEFAULT_TIMEOUT),
        concurrency=int(concurrency) if concurrency not in (None, "", "null") else None,
        on_progress=on_progress,
        should_stop=should_stop,
        session=session,
    )
    return {
        "command": "rate-limit",
        "target": url,
        "summary": summary,
        "timestamp": now_timestamp(),
        **options.describe(),
    }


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
        self.last_seen = time.monotonic()
        self.finished: Optional[float] = None

    def should_stop(self) -> bool:
        if time.monotonic() - self.last_seen > ABANDONED_AFTER:
            self.stop_requested.set()  # The page stopped asking for progress: it was closed.
        return self.stop_requested.is_set()

    def view(self) -> Dict[str, Any]:
        out = {"id": self.id, "command": self.command, "state": self.state, "done": self.done,
               "total": self.total, "detail": self.detail, "waiting": self.waiting, "error": self.error,
               "phase": self.phase}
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
               cookie_samesite: str = "Strict") -> Flask:
    """allow_any_host turns off the check that requests are addressed to this machine (--allow-remote).

    With a token (--container, --desktop), every request must carry it: the address printed at startup
    has it as ?token=..., which the page swaps for a cookie. The host check alone can't stop a direct
    client on another machine, which can send "Host: localhost" if the port is published beyond 127.0.0.1.
    cookie_samesite is "Lax" in --desktop mode: an app's own start page loads the first address, and
    WebKit withholds a Strict cookie set by a redirect that another origin started.
    """
    app = Flask(__name__)
    token_cookie = token_cookie_name(token) if token else ""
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
        if not allow_any_host and (urlsplit("//" + request.host).hostname or "") not in LOOPBACK_NAMES:
            return jsonify({"error": "This wafmap web UI only answers requests addressed to "
                                     "127.0.0.1 or localhost."}), 403
        origin = request.headers.get("Origin")
        if origin and urlsplit(origin).netloc != request.host:
            return jsonify({"error": "Requests from other sites are refused."}), 403
        if token and request.path != "/favicon.ico":  # Browsers fetch the icon before the cookie is set.
            given = request.args.get("token", "")
            if given and hmac.compare_digest(given, token):
                # Swap the token in the address for a cookie, so it leaves the address bar and history.
                response = redirect(request.path)
                response.set_cookie(token_cookie, token, httponly=True, samesite=cookie_samesite, path="/")
                return response
            if not hmac.compare_digest(request.cookies.get(token_cookie, ""), token):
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
        payload = request.get_json(silent=True) or {}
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
        payload = request.get_json(silent=True) or {}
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
        payload = request.get_json(silent=True) or {}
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
                                f"{label} of {payload.get('url', '?')} failed: {job.error}")
                elif job.stop_requested.is_set():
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
        payload = request.get_json(silent=True) or {}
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
    import argparse
    import sys
    import webbrowser

    parser = argparse.ArgumentParser(description="Run the wafmap web interface.")
    parser.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None,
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
    app = create_app(allow_any_host=not local and args.allow_remote, token=token, assume_yes=args.yes,
                     cookie_samesite="Lax" if args.desktop else "Strict")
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
