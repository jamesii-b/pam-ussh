//go:build darwin || linux
// +build darwin linux

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"time"
)

// SecuirdResponseData contains the sudo check response from Secuird
type SecuirdResponseData struct {
	CanSudo bool   `json:"can_sudo"`
	UserID  string `json:"user_id"`
}

// SecuirdResponse is the full API response structure
type SecuirdResponse struct {
	Data    SecuirdResponseData `json:"data"`
	Success bool                `json:"success"`
}

// VerifySudoWithSecuird checks if a user can sudo by querying the Secuird API
// with the certificate serial number
func VerifySudoWithSecuird(uid int, username string, certSerial uint64) (bool, error) {
	baseURL := getSecuirdURL()
	apiKey := getSecuirdAPIKey()

	if apiKey == "" {
		pamLog("SECUIRD_API_KEY not set, cannot verify sudo")
		return false, fmt.Errorf("API key not configured")
	}

	url := fmt.Sprintf("%s/api/v1/sudo/check", baseURL)

	reqBody := map[string]interface{}{
		"api_key":            apiKey,
		"certificate_serial": fmt.Sprintf("%d", certSerial),
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return false, fmt.Errorf("failed to marshal request body: %v", err)
	}

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(bodyBytes))
	if err != nil {
		return false, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to connect to Secuird API at %s: %v", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyContent, _ := ioutil.ReadAll(resp.Body)
		return false, fmt.Errorf("Secuird API returned status %d: %s", resp.StatusCode, string(bodyContent))
	}

	var result SecuirdResponse
	err = json.NewDecoder(resp.Body).Decode(&result)
	if err != nil {
		return false, fmt.Errorf("failed to decode Secuird response: %v", err)
	}

	return result.Data.CanSudo, nil
}

// getSecuirdURL returns the base URL for the Secuird API
func getSecuirdURL() string {
	url := os.Getenv("SECUIRD_API_URL")
	if url == "" {
		url = "https://api.secuird.tech"
	}
	return url
}

// getSecuirdAPIKey returns the API key for Secuird from environment
func getSecuirdAPIKey() string {
	return os.Getenv("SECUIRD_API_KEY")
}
