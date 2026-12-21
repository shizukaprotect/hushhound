package ml

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"sync"
)

// The model is a gradient-boosted ensemble of small regression trees (scikit-learn's
// GradientBoostingClassifier), exported by ml/train.py. Scoring a candidate walks each tree
// from the root to a leaf and adds up the leaves: a few hundred comparisons, no allocation.

//go:embed model.json
var modelJSON []byte

type tree struct {
	Feature   []int     `json:"f"` // -1 at a leaf
	Threshold []float64 `json:"t"`
	Left      []int     `json:"l"`
	Right     []int     `json:"r"`
	Value     []float64 `json:"v"`
}

// Model is a loaded classifier.
type Model struct {
	Features     []string `json:"features"`
	Init         float64  `json:"init"`
	LearningRate float64  `json:"learning_rate"`
	Threshold    float64  `json:"threshold"` // reported, as low severity
	Medium       float64  `json:"medium"`    // reported as medium severity
	Trees        []tree   `json:"trees"`
	Trained      string   `json:"trained"` // what it was trained on, for `hushhound version`
}

var (
	loadOnce sync.Once
	builtin  *Model
	loadErr  error
)

// Builtin returns the model compiled into the binary.
func Builtin() (*Model, error) {
	loadOnce.Do(func() { builtin, loadErr = Parse(modelJSON) })
	return builtin, loadErr
}

// Parse reads a model and checks that it was trained on the features this build computes.
func Parse(data []byte) (*Model, error) {
	var m Model
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("ml model: %w", err)
	}
	if len(m.Features) != len(FeatureNames) {
		return nil, fmt.Errorf("ml model: trained on %d features, this build computes %d", len(m.Features), len(FeatureNames))
	}
	for i, f := range m.Features {
		if f != FeatureNames[i] {
			return nil, fmt.Errorf("ml model: feature %d is %q, expected %q", i, f, FeatureNames[i])
		}
	}
	for _, t := range m.Trees {
		n := len(t.Feature)
		if len(t.Threshold) != n || len(t.Left) != n || len(t.Right) != n || len(t.Value) != n {
			return nil, fmt.Errorf("ml model: malformed tree")
		}
		for i := 0; i < n; i++ {
			if t.Feature[i] >= len(FeatureNames) || (t.Feature[i] >= 0 && (t.Left[i] <= i || t.Right[i] <= i || t.Left[i] >= n || t.Right[i] >= n)) {
				return nil, fmt.Errorf("ml model: malformed tree")
			}
		}
	}
	return &m, nil
}

// Score returns the probability, from 0 to 1, that a candidate with these features is a real
// credential.
func (m *Model) Score(x []float64) float64 {
	sum := m.Init
	for i := range m.Trees {
		t := &m.Trees[i]
		n := 0
		for t.Feature[n] >= 0 {
			if x[t.Feature[n]] <= t.Threshold[n] {
				n = t.Left[n]
			} else {
				n = t.Right[n]
			}
		}
		sum += m.LearningRate * t.Value[n]
	}
	return 1 / (1 + math.Exp(-sum))
}
