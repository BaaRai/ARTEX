package intercept

import "github.com/Autumn-27/artex/db"

// MoneyWritePattern is the canonical pattern for the operator's "money paths"
// ask-rule and the egress money-window pacing — ONE source of truth shared by
// both. The const itself lives in package db (onda 7 T4) because the
// seedDefaultInterceptRulesV5 rule that carries it must be seeded from the db
// package and intercept already imports db (the reverse edge would cycle);
// this alias keeps every existing consumer (egress, tests) compiling.
// Full matching-model contract: see db/money_pattern.go.
const MoneyWritePattern = db.MoneyWritePattern
