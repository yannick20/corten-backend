name: 🐛 Bug report
description: Un comportement incorrect de corten-server
labels: [bug]
body:
  - type: textarea
    id: what-happened
    attributes:
      label: Que s'est-il passé ?
      description: Décrivez le comportement observé vs attendu.
      placeholder: |
        Attendu : …
        Observé : …
    validations:
      required: true
  - type: dropdown
    id: edition
    attributes:
      label: Édition
      options:
        - Cloud (compte sur corten.dev)
        - Self-hosted (feature `self-hosted`)
        - Docker compose
        - Build depuis les sources
    validations:
      required: true
  - type: textarea
    id: module
    attributes:
      label: Module concerné
      description: AUTH / DATA / REALTIME / PUSH / STORAGE / quotas / gateway
      placeholder: ex: DATA — GET /v1/docs avec un filtre f.status=active
  - type: textarea
    id: reproduction
    attributes:
      label: Étapes pour reproduire
      placeholder: |
        1. curl …
        2. …
    validations:
      required: true
  - type: textarea
    id: logs
    attributes:
      label: Logs
      description: Sortie RUST_LOG=debug pertinente — **masquez vos api_key et tokens**.
      render: shell
