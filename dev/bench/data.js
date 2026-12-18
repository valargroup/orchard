window.BENCHMARK_DATA = {
  "lastUpdate": 1797616953258,
  "repoUrl": "https://github.com/valargroup/orchard",
  "entries": {
    "Orchard Benchmarks": [
      {
        "commit": {
          "author": {
            "email": "daira@jacaranda.org",
            "name": "Daira-Emma Hopwood",
            "username": "daira"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a8a1880230faa6c4ce45b6149fe7f9fa0085aced",
          "message": "Merge pull request #547 from mitschabaude-bot/ironwood-fixture-dump\n\nAdd reproducible Ironwood Action fixture dumps",
          "timestamp": "2026-12-17T05:16:37Z",
          "tree_id": "f707e4051a21dd586b0e2b2d0722ea811868b49b",
          "url": "https://github.com/valargroup/orchard/commit/a8a1880230faa6c4ce45b6149fe7f9fa0085aced"
        },
        "date": 1797616952102,
        "tool": "cargo",
        "benches": [
          {
            "name": "proving/bundle/1",
            "value": 2523804118,
            "range": "± 28041938",
            "unit": "ns/iter"
          },
          {
            "name": "proving/bundle/2",
            "value": 2520691433,
            "range": "± 119230486",
            "unit": "ns/iter"
          },
          {
            "name": "proving/bundle/3",
            "value": 3607385750,
            "range": "± 8765149",
            "unit": "ns/iter"
          },
          {
            "name": "proving/bundle/4",
            "value": 4711290570,
            "range": "± 31535428",
            "unit": "ns/iter"
          },
          {
            "name": "verifying/bundle/1",
            "value": 19076662,
            "range": "± 240614",
            "unit": "ns/iter"
          },
          {
            "name": "verifying/bundle/2",
            "value": 19045090,
            "range": "± 227407",
            "unit": "ns/iter"
          },
          {
            "name": "verifying/bundle/3",
            "value": 22011450,
            "range": "± 251485",
            "unit": "ns/iter"
          },
          {
            "name": "verifying/bundle/4",
            "value": 24876052,
            "range": "± 357978",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine",
            "value": 79581,
            "range": "± 533",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_level/1",
            "value": 79357,
            "range": "± 663",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_level/32",
            "value": 2538383,
            "range": "± 21810",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_level/256",
            "value": 20314537,
            "range": "± 64997",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/1",
            "value": 71297,
            "range": "± 275",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/16",
            "value": 750728,
            "range": "± 70451",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/64",
            "value": 1933825,
            "range": "± 54953",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/128",
            "value": 3852880,
            "range": "± 133637",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/512",
            "value": 15357101,
            "range": "± 334160",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/2048",
            "value": 61297584,
            "range": "± 1406799",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/8192",
            "value": 245927659,
            "range": "± 12770808",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh/combine_pairs/32768",
            "value": 984679440,
            "range": "± 34879121",
            "unit": "ns/iter"
          },
          {
            "name": "note-decryption/valid",
            "value": 994206,
            "range": "± 13811",
            "unit": "ns/iter"
          },
          {
            "name": "note-decryption/invalid",
            "value": 103720,
            "range": "± 666",
            "unit": "ns/iter"
          },
          {
            "name": "note-decryption/compact-valid",
            "value": 992056,
            "range": "± 11995",
            "unit": "ns/iter"
          },
          {
            "name": "compact-note-decryption/invalid",
            "value": 1095799741,
            "range": "± 2911499",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/valid/10",
            "value": 10026637,
            "range": "± 188019",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/invalid/10",
            "value": 1116383,
            "range": "± 20323",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/compact-valid/10",
            "value": 9996234,
            "range": "± 25812",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/compact-invalid/10",
            "value": 1082086,
            "range": "± 7803",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/valid/50",
            "value": 49989157,
            "range": "± 288981",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/invalid/50",
            "value": 5498357,
            "range": "± 15073",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/compact-valid/50",
            "value": 49886990,
            "range": "± 365793",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/compact-invalid/50",
            "value": 5333856,
            "range": "± 110191",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/valid/100",
            "value": 100046111,
            "range": "± 1132203",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/invalid/100",
            "value": 10975481,
            "range": "± 96449",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/compact-valid/100",
            "value": 99831806,
            "range": "± 963899",
            "unit": "ns/iter"
          },
          {
            "name": "batch-note-decryption/compact-invalid/100",
            "value": 10649996,
            "range": "± 117622",
            "unit": "ns/iter"
          },
          {
            "name": "orchard-k11/prove-one-action",
            "value": 3314356353,
            "range": "± 13111893",
            "unit": "ns/iter"
          },
          {
            "name": "derive_fvk",
            "value": 381986,
            "range": "± 8116",
            "unit": "ns/iter"
          },
          {
            "name": "default_address",
            "value": 320711,
            "range": "± 2536",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh",
            "value": 79509,
            "range": "± 509",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/1",
            "value": 79457,
            "range": "± 1276",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/1",
            "value": 71658,
            "range": "± 679",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/2",
            "value": 159019,
            "range": "± 627",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/2",
            "value": 141254,
            "range": "± 1683",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/4",
            "value": 318070,
            "range": "± 2365",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/4",
            "value": 281564,
            "range": "± 17417",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/8",
            "value": 637606,
            "range": "± 9604",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/8",
            "value": 561476,
            "range": "± 2891",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/16",
            "value": 1273443,
            "range": "± 20075",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/16",
            "value": 1123145,
            "range": "± 7565",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/32",
            "value": 2544122,
            "range": "± 24053",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/32",
            "value": 2246080,
            "range": "± 31140",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/64",
            "value": 5092618,
            "range": "± 55821",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/64",
            "value": 4488795,
            "range": "± 56919",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/128",
            "value": 10174718,
            "range": "± 51496",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/128",
            "value": 8973523,
            "range": "± 61048",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/256",
            "value": 20390182,
            "range": "± 235436",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/256",
            "value": 17954909,
            "range": "± 192995",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/scalar/512",
            "value": 40739259,
            "range": "± 255614",
            "unit": "ns/iter"
          },
          {
            "name": "merkle_crh_batch/batch/512",
            "value": 35899318,
            "range": "± 217290",
            "unit": "ns/iter"
          },
          {
            "name": "public_value_commitment/zero",
            "value": 9,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "public_value_commitment/fee",
            "value": 724,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "public_value_commitment/negative_fee",
            "value": 734,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "public_value_commitment/i64_min",
            "value": 53,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "public_value_commitment/u64_max",
            "value": 397,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}