# Project Context

## Overview

- **Project**: `config-converter` (Config Bridge) — a browser-local Clash / Mihomo, Quantumult X, and TXT-to-HTML converter built with Vite.
- **Repository**: `havardzzl/file-converter` (`git@github.com:havardzzl/file-converter.git`, production branch: `main`).

## Commands

- Install dependencies: `npm install`
- Local dev server: `npm run dev`
- Production build: `npm run build` (outputs to `dist/`)
- Run tests: `npm test` (`node --test tests/*.test.js`)

## Vercel Deployment Info

This repository is linked locally (via `.vercel/project.json`, gitignored) and connected on GitHub to the following Vercel project:

- **Project Name**: `file-converter`
- **Project ID**: `prj_UKAtpiXlJyPrJ05fV8NUGjZ9YZjh`
- **Team / Scope**: `zhangzhongliangzzl-9189s-projects` (`team_GTsE8RoUaARJRmoHB0lTlQlX`, display name: `zhangzhongliangzzl-9189's projects`)
- **Production URL**: https://file-converter-theta-indol.vercel.app
- **Framework Preset**: Vite
- **Region**: `iad1`
- **Notes**: Do not commit `.vercel/` or `.env.local` (both are gitignored).

## Workflow & Release Policy

- **Sync to GitHub and Deploy to Vercel**: For all code or configuration changes in this repository, after verifying tests (`npm test`) and build (`npm run build`) as applicable:
  1. Commit and push changes to GitHub (`origin/main`).
  2. Deploy/update production on Vercel (`vercel --prod --yes` or confirm the GitHub-triggered production deployment reaches `READY`).

