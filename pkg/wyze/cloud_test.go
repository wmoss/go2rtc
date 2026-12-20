package wyze

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCloudConcurrentCameraAccess(t *testing.T) {
	c := NewCloud("", "")
	c.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		const body = `{"code":"1","data":{"device_list":[{"mac":"D03F27D6709B","nickname":"Backyard","product_model":"HL_CFL2","product_type":"Camera","conn_state":1,"device_params":{"ip":"192.168.1.13","dtls":1}}]}}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     http.Header{},
		}, nil
	})}

	c.stateMu.Lock()
	c.accessToken = "token"
	c.userID = "user"
	c.stateMu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := c.GetCameraList(); err != nil {
				t.Errorf("GetCameraList: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := c.GetCamera("D03F27D6709B"); err != nil {
				t.Errorf("GetCamera: %v", err)
			}
		}()
	}
	wg.Wait()
}
