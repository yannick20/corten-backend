name: ✨ Feature request
description: Proposition de fonctionnalité (cahier des charges, module, DX)
labels: [enhancement]
body:
  - type: textarea
    id: problem
    attributes:
      label: Quel problème résoudriez-vous ?
      description: Décrivez le besoin AVANT la solution.
      placeholder: Je construis une app de chat et j'ai besoin de…
    validations:
      required: true
  - type: textarea
    id: solution
    attributes:
      label: Solution envisagée
      description: Ce que vous aimeriez voir — API, comportement, configuration.
    validations:
      required: true
  - type: dropdown
    id: scope
    attributes:
      label: Portée estimée
      options:
        - Un module existant (AUTH, DATA, REALTIME, PUSH, STORAGE)
        - La console développeur
        - Les SDKs clients
        - Le self-hosting / déploiement
        - Autre / je ne sais pas
  - type: textarea
    id: context
    attributes:
      label: Contexte additionnel
      description: Alternatives envisagées (Firebase, Supabase, PocketBase…), liens.
