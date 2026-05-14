# Lockforge Security Workbench

Lockforge is a human-operated security web application for monitoring risk, scanning pasted text for secrets, producing evidence reports, and designing small 3D printable security accessories.

## Run It

```bash
npm run dev
```

Open the local URL printed by the server.

## What Is Built

- Security command dashboard with risk scoring, control toggles, incidents, assets, isolation actions, and an evidence trail.
- Local secret scanner for copied environment files, request headers, logs, and terminal output.
- Secret redaction and sanitized text export for sharing evidence without leaking credentials.
- Security header audit for pasted response headers.
- Identity access review with principal risk scores, step-up actions, suspensions, and exportable review records.
- Response playbook bench with scenario runbooks, step tracking, drill timer, and runbook export.
- Evidence report export as JSON.
- Three.js model studio for badge blanks, sensor mounts, camera wedges, tamper seals, cable tags, wall plates, and custom primitives.
- Printable plates with real through-holes, raised code bars, model health checks, and manifest export.
- Slicer-ready exports for `.stl` and `.3mf` files.

## Upgrade Plan

1. Add WebAuthn passkeys, recovery-code ceremonies, and break-glass accounts.
2. Add encrypted local drafts and signed evidence exports.
3. Import assets from CSV, MDM exports, and cloud inventory.
4. Add playbook timers, ownership handoff, and drill scoring.
5. Add SBOM/dependency risk review and honeytoken rotation reminders.
6. Add 3D model manifold checks, embossed labels, snap tabs, version history, and slicer presets.
7. Add policy-as-code exports for Git review.
8. Add append-only audit storage and retention controls.
9. Add user-owned hardware libraries for approved printable mounts, tags, seals, and emergency kits.
10. Add offline tabletop packs that bundle playbooks, contact lists, evidence forms, and printable labels.
