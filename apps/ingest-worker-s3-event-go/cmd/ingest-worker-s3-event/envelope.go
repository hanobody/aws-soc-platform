package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type cloudTrailRecord struct {
	EventID             string          `json:"eventID"`
	EventTime           string          `json:"eventTime"`
	EventSource         string          `json:"eventSource"`
	EventName           string          `json:"eventName"`
	EventType           string          `json:"eventType"`
	EventCategory       string          `json:"eventCategory"`
	ReadOnly            any             `json:"readOnly"`
	RecipientAccountID  string          `json:"recipientAccountId"`
	AWSRegion           string          `json:"awsRegion"`
	SourceIPAddress     string          `json:"sourceIPAddress"`
	UserAgent           string          `json:"userAgent"`
	RequestID           string          `json:"requestID"`
	ErrorCode           string          `json:"errorCode"`
	ErrorMessage        string          `json:"errorMessage"`
	RequestParameters   json.RawMessage `json:"requestParameters"`
	ResponseElements    json.RawMessage `json:"responseElements"`
	AdditionalEventData json.RawMessage `json:"additionalEventData"`
	UserIdentity        struct {
		Type           string `json:"type"`
		PrincipalID    string `json:"principalId"`
		ARN            string `json:"arn"`
		AccountID      string `json:"accountId"`
		UserName       string `json:"userName"`
		AccessKeyID    string `json:"accessKeyId"`
		InvokedBy      string `json:"invokedBy"`
		SessionContext struct {
			SessionIssuer struct {
				Type     string `json:"type"`
				ARN      string `json:"arn"`
				UserName string `json:"userName"`
			} `json:"sessionIssuer"`
		} `json:"sessionContext"`
	} `json:"userIdentity"`
	Resources []struct {
		ARN       string `json:"ARN"`
		AccountID string `json:"accountId"`
		Type      string `json:"type"`
	} `json:"resources"`
}

func (r *cloudTrailRecord) EventTimeParsed() time.Time {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(r.EventTime))
	if err != nil {
		return time.Now().UTC()
	}
	return t.UTC()
}

type CloudTrailEnvelope struct {
	EventID      string
	IngestSource string
	AWS          struct {
		AccountID string
		Region    string
		Partition string
	}
	Event struct {
		EventSource   string
		EventName     string
		EventTime     time.Time
		EventCategory string
	}
	Actor struct {
		PrincipalType string
		ARN           string
		AccountID     string
		UserName      string
		AccessKeyID   string
	}
	Network struct {
		SourceIP  string
		UserAgent string
	}
	Resource struct {
		ResourceType string
		ResourceID   string
		ResourceName string
		ResourceARN  string
	}
	Request struct {
		RequestID         string
		RequestParameters json.RawMessage
		ResponseElements  json.RawMessage
	}
	RawEvent json.RawMessage
}

func buildEnvelope(raw json.RawMessage, record *cloudTrailRecord, bucket string) (CloudTrailEnvelope, error) {
	var e CloudTrailEnvelope
	eventTime, err := time.Parse(time.RFC3339, strings.TrimSpace(record.EventTime))
	if err != nil {
		return e, fmt.Errorf("parse eventTime: %w", err)
	}
	e.EventID = record.EventID
	e.IngestSource = "s3.object-created:" + bucket
	e.AWS.AccountID = nonEmpty(record.RecipientAccountID, record.UserIdentity.AccountID)
	e.AWS.Region = record.AWSRegion
	e.AWS.Partition = inferPartition(*record)
	e.Event.EventSource = record.EventSource
	e.Event.EventName = record.EventName
	e.Event.EventTime = eventTime.UTC()
	e.Event.EventCategory = nonEmpty(record.EventCategory, "Management")
	e.Actor.PrincipalType = record.UserIdentity.Type
	e.Actor.ARN = record.UserIdentity.ARN
	e.Actor.AccountID = record.UserIdentity.AccountID
	e.Actor.UserName = record.UserIdentity.UserName
	e.Actor.AccessKeyID = record.UserIdentity.AccessKeyID
	e.Network.SourceIP = record.SourceIPAddress
	e.Network.UserAgent = record.UserAgent
	e.Request.RequestID = record.RequestID
	e.Request.RequestParameters = normalizeRawJSON(record.RequestParameters)
	e.Request.ResponseElements = normalizeRawJSON(record.ResponseElements)
	e.RawEvent = raw

	req := rawMessageString(e.Request.RequestParameters)
	resp := rawMessageString(e.Request.ResponseElements)
	e.Resource.ResourceType = inferResourceTypeFromRequest(record.EventName, record.EventSource, req, resp)
	e.Resource.ResourceID, e.Resource.ResourceName = extractResourceFromRequest(record.EventName, record.EventSource, req, resp)
	e.Resource.ResourceARN = inferResourceARN(*record, e.Resource.ResourceID)
	if e.Resource.ResourceARN == "" && looksLikeARN(e.Resource.ResourceID) {
		e.Resource.ResourceARN = e.Resource.ResourceID
	}
	return e, nil
}
