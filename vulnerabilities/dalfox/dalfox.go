package main

import (
	"encoding/json"
	"errors"
)

// dalfoxMeta is the scan envelope dalfox prints as the first JSONL line,
// {"meta": {...}}. Only the fields the adapter acts on are decoded.
type dalfoxMeta struct {
	DalfoxVersion  string          `json:"dalfox_version"`
	FindingsCount  int             `json:"findings_count"`
	Incomplete     bool            `json:"incomplete"`
	FailedRequests int             `json:"failed_requests"`
	TotalRequests  int             `json:"total_requests"`
	TargetSummary  []targetSummary `json:"target_summary"`
}

// targetSummary is one target's outcome: status is findings, clean, skipped
// or incomplete; error_code names why (CONNECTION_FAILED, SCAN_TIMEOUT,
// SESSION_LOST, TRUNCATED_PARAM_CAP, …).
type targetSummary struct {
	Target        string `json:"target"`
	Method        string `json:"method"`
	Status        string `json:"status"`
	FindingsCount int    `json:"findings_count"`
	ErrorCode     string `json:"error_code"`
	ErrorMessage  string `json:"error_message"`
}

// dalfoxFinding is one result line (dalfox v3 `-f jsonl`).
type dalfoxFinding struct {
	Type             string `json:"type"`
	TypeDescription  string `json:"type_description"`
	InjectType       string `json:"inject_type"`
	Method           string `json:"method"`
	Data             string `json:"data"`
	Param            string `json:"param"`
	Payload          string `json:"payload"`
	Evidence         string `json:"evidence"`
	CWE              string `json:"cwe"`
	Severity         string `json:"severity"`
	MessageID        int    `json:"message_id"`
	MessageStr       string `json:"message_str"`
	Location         string `json:"location"`
	DetectionMethod  string `json:"detection_method"`
	Confidence       string `json:"confidence"`
	ConfidenceReason string `json:"confidence_reason"`
}

// dalfoxLine is one decoded JSONL line: exactly one of Meta or Finding is set.
type dalfoxLine struct {
	Meta    *dalfoxMeta
	Finding *dalfoxFinding
}

// decodeLine decodes one line of dalfox JSONL output. Unknown fields are
// ignored so a newer dalfox adding fields still parses; a line that is neither
// the meta envelope nor a finding is an error.
func decodeLine(b []byte) (dalfoxLine, error) {
	var probe struct {
		Meta json.RawMessage `json:"meta"`
		dalfoxFinding
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return dalfoxLine{}, err
	}
	if len(probe.Meta) > 0 && string(probe.Meta) != "null" {
		var m dalfoxMeta
		if err := json.Unmarshal(probe.Meta, &m); err != nil {
			return dalfoxLine{}, err
		}
		return dalfoxLine{Meta: &m}, nil
	}
	if probe.Type == "" && probe.MessageStr == "" {
		return dalfoxLine{}, errors.New("neither a meta envelope nor a dalfox finding")
	}
	f := probe.dalfoxFinding
	return dalfoxLine{Finding: &f}, nil
}
