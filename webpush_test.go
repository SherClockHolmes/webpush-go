package webpush

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type testHTTPClient struct{}

func (*testHTTPClient) Do(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 201}, nil
}

func getURLEncodedTestSubscription() *Subscription {
	return &Subscription{
		Endpoint: "https://updates.push.services.mozilla.com/wpush/v2/gAAAAA",
		Keys: Keys{
			P256dh: "BNNL5ZaTfK81qhXOx23-wewhigUeFb632jN6LvRWCFH1ubQr77FE_9qV1FuojuRmHP42zmf34rXgW80OvUVDgTk",
			Auth:   "zqbxT6JKstKSY9JKibZLSQ",
		},
	}
}

func getStandardEncodedTestSubscription() *Subscription {
	return &Subscription{
		Endpoint: "https://updates.push.services.mozilla.com/wpush/v2/gAAAAA",
		Keys: Keys{
			P256dh: "BNNL5ZaTfK81qhXOx23+wewhigUeFb632jN6LvRWCFH1ubQr77FE/9qV1FuojuRmHP42zmf34rXgW80OvUVDgTk=",
			Auth:   "zqbxT6JKstKSY9JKibZLSQ==",
		},
	}
}

func TestSendNotificationToURLEncodedSubscription(t *testing.T) {
	tests := []struct {
		authScheme AuthScheme
	}{
		{Vapid},
		{WebPush},
	}

	for _, test := range tests {
		resp, err := SendNotification([]byte("Test"), getURLEncodedTestSubscription(), &Options{
			HTTPClient:      &testHTTPClient{},
			RecordSize:      3070,
			Subscriber:      "<EMAIL@EXAMPLE.COM>",
			Topic:           "test_topic",
			TTL:             0,
			Urgency:         "low",
			VAPIDPublicKey:  "test-public",
			VAPIDPrivateKey: "test-private",
			AuthScheme:      test.authScheme,
		})
		if err != nil {
			t.Fatal(err)
		}

		if resp.StatusCode != 201 {
			t.Fatalf(
				"Incorreect status code, expected=%d, got=%d",
				resp.StatusCode,
				201,
			)
		}
	}
}

func TestSendNotificationToStandardEncodedSubscription(t *testing.T) {
	tests := []struct {
		authScheme AuthScheme
	}{
		{Vapid},
		{WebPush},
	}

	for _, test := range tests {
		resp, err := SendNotification([]byte("Test"), getStandardEncodedTestSubscription(), &Options{
			HTTPClient:      &testHTTPClient{},
			Subscriber:      "<EMAIL@EXAMPLE.COM>",
			Topic:           "test_topic",
			TTL:             0,
			Urgency:         "low",
			VAPIDPublicKey:  "test-public",
			VAPIDPrivateKey: "testKey",
			AuthScheme:      test.authScheme,
		})
		if err != nil {
			t.Fatal(err)
		}

		if resp.StatusCode != 201 {
			t.Fatalf(
				"Incorreect status code, expected=%d, got=%d",
				resp.StatusCode,
				201,
			)
		}
	}
}

func TestSendTooLargeNotification(t *testing.T) {
	tests := []struct {
		authScheme AuthScheme
	}{
		{Vapid},
		{WebPush},
	}

	for _, test := range tests {
		_, err := SendNotification([]byte(strings.Repeat("Test", int(MaxRecordSize))), getStandardEncodedTestSubscription(), &Options{
			HTTPClient:      &testHTTPClient{},
			Subscriber:      "<EMAIL@EXAMPLE.COM>",
			Topic:           "test_topic",
			TTL:             0,
			Urgency:         "low",
			VAPIDPublicKey:  "test-public",
			VAPIDPrivateKey: "testKey",
			AuthScheme:      test.authScheme,
		})
		if err == nil {
			t.Fatalf("Error is nil, expected=%s", ErrMaxPadExceeded)
		}
	}
}

type bodySizeHTTPClient struct{ size int }

func (c *bodySizeHTTPClient) Do(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	c.size = len(body)
	return &http.Response{StatusCode: 201}, err
}

func TestPaddingOnlyWithRecordSize(t *testing.T) {
	// 86 bytes of header, 1 of padding delimiter, 16 of authentication tag
	const overhead = 103
	maxMessage := int(MaxRecordSize) - overhead

	tests := []struct {
		name       string
		message    int
		recordSize uint32
		size       int
		err        error
	}{
		{"not padded by default", 4, 0, 4 + overhead, nil},
		{"empty message", 0, 0, overhead, nil},
		{"largest message", maxMessage, 0, int(MaxRecordSize), nil},
		{"message too large", maxMessage + 1, 0, 0, ErrMaxPadExceeded},
		{"padded to RecordSize", 4, 2048, 2048, nil},
		{"message larger than RecordSize", 2048, 2048, 0, ErrMaxPadExceeded},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &bodySizeHTTPClient{}
			_, err := SendNotification([]byte(strings.Repeat("x", test.message)), getStandardEncodedTestSubscription(), &Options{
				HTTPClient:      client,
				RecordSize:      test.recordSize,
				Subscriber:      "<EMAIL@EXAMPLE.COM>",
				VAPIDPublicKey:  "test-public",
				VAPIDPrivateKey: "testKey",
			})
			if !errors.Is(err, test.err) {
				t.Fatalf("Incorrect error, expected=%v, got=%v", test.err, err)
			}
			if client.size != test.size {
				t.Fatalf("Incorrect body size, expected=%d, got=%d", test.size, client.size)
			}
		})
	}
}
