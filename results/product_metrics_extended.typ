#let data = csv("product_metrics_extended.csv")

#let headers = data.first()
#let rows = data.slice(1)

#let get-metric(dataset, metric, column: 2) = {
  let result = rows.find(
    row => row.at(0) == dataset and row.at(1) == metric
  )

  if result == none {
    return "N/A"
  }

  result.at(column)
}

#let datasets = (
  "Chat JS",
  "Chat TS",
  "Codesearchnet",
  "Chat JS Extracted Top Level",
  "Chat TS Extracted Top Level",
  "Codesearchnet Extracted Top Level",
  "Chat JS Extracted All",
  "Chat TS Extracted All",
  "Codesearchnet Extracted All",
)

#table(
  columns: 2,
  table.header(
    [*Dataset*],
    [*Number of Samples*],
  ),
  ..datasets.map(dataset => (
    [#dataset],
    [#get-metric(dataset, "NSAMPLES", column: 6)],
  )).flatten(),
)

#let metrics = (
  ("NLOC", "NLOC"),
  ("CCN", "CCN"),
  ("Token Count", "TOKEN_COUNT"),
  ("Halstead Vocabulary", "HALSTEAD_VOCAB"),
  ("Halstead Length", "HALSTEAD_LENGTH"),
  ("Halstead Volume", "HALSTEAD_VOLUME"),
  ("Halstead Difficulty", "HALSTEAD_DIFFICULTY"),
  ("Halstead Effort", "HALSTEAD_EFFORT"),
)

#table(
  columns: 4,
  align: center,
  table.header(
    [*Metric*],
    [*Chat JS*],
    [*Chat TS*],
    [*CodeSearchNet*],
  ),
  ..metrics.map(((label, metric)) => (
    [#label],
    [#get-metric(datasets.at(0), metric) ± #get-metric(datasets.at(0), metric, column: 5)],
    [#get-metric(datasets.at(1), metric) ± #get-metric(datasets.at(1), metric, column: 5)],
    [#get-metric(datasets.at(2), metric) ± #get-metric(datasets.at(2), metric, column: 5)],
  )).flatten(),
)

#table(
  columns: 7,
  align: center,
  table.header(
    [*Metric*],
    [*Chat JS Extracted Top Level*],
    [*Chat TS Extracted Top Level*],
    [*CSN Extracted Top Level*],
    [*Chat JS Extracted All*],
    [*Chat TS Extracted All*],
    [*CSN Extracted All*],
  ),
  ..metrics.map(((label, metric)) => (
    [#label],
    [#get-metric(datasets.at(3), metric) ± #get-metric(datasets.at(3), metric, column: 5)],
    [#get-metric(datasets.at(4), metric) ± #get-metric(datasets.at(4), metric, column: 5)],
    [#get-metric(datasets.at(5), metric) ± #get-metric(datasets.at(5), metric, column: 5)],
    [#get-metric(datasets.at(6), metric) ± #get-metric(datasets.at(6), metric, column: 5)],
    [#get-metric(datasets.at(7), metric) ± #get-metric(datasets.at(7), metric, column: 5)],
    [#get-metric(datasets.at(8), metric) ± #get-metric(datasets.at(8), metric, column: 5)],
  )).flatten(),
)
