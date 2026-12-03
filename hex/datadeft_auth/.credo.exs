%{
  configs: [
    %{
      name: "default",
      strict: true,
      files: %{included: ["lib/", "test/"], excluded: []},
      checks: %{
        extra: [
          # Credo's defaults are nesting 2 and complexity 9. The rate limits, PoW
          # budget, session refresh, SSO refresh and config validators sit at
          # these limits; anything beyond them fails.
          {Credo.Check.Refactor.Nesting, max_nesting: 3},
          {Credo.Check.Refactor.CyclomaticComplexity, max_complexity: 11}
        ]
      }
    }
  ]
}
