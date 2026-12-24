// Package directory defines the directory records that Pomerium Enterprise and the
// github.com/pomerium/datasource providers store in the databroker. The record types
// and JSON field names must match the ones used by those writers.
//
// Copied from github.com/pomerium/datasource v0.34.1-0.20261222132514-c3989cf4b81b.
// Copyright 2022, Pomerium Inc. Licensed under the Apache License, Version 2.0.
package directory

const (
	GroupRecordType = "pomerium.io/DirectoryGroup"
	UserRecordType  = "pomerium.io/DirectoryUser"
)

// A User represents a user in a directory.
type User struct {
	ID          string   `json:"id,omitempty"`
	GroupIDs    []string `json:"group_ids,omitempty"`
	DisplayName string   `json:"display_name,omitempty"`
	Email       string   `json:"email,omitempty"`
}

// A Group represents a group in a directory.
type Group struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}
