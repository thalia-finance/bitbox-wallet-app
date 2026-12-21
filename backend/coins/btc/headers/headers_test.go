// SPDX-License-Identifier: Apache-2.0

package headers

import (
	"errors"
	"testing"
	"time"

	"github.com/BitBoxSwiss/bitbox-wallet-app/backend/coins/btc/blockchain"
	"github.com/BitBoxSwiss/bitbox-wallet-app/backend/coins/btc/blockchain/mocks"
	"github.com/BitBoxSwiss/block-client-go/electrum/types"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestClose(t *testing.T) {
	headers := NewHeaders(
		&chaincfg.TestNet3Params,
		&dbMock{},
		&mocks.BlockchainMock{},
		(&logrus.Logger{}).WithField("group", "headers_test"),
	)
	didFinish := make(chan struct{})
	headers.testDownloadFinished = func() {
		close(didFinish)
	}
	require.NoError(t, headers.Initialize())

	require.NoError(t, headers.Close())
	select {
	case <-didFinish:
	case <-time.After(5 * time.Second):
		require.Fail(t, "did not shut down")
	}

}

// TestFetchHoldsNoLock checks that a header fetch that does not return, as
// while no Electrum server is reachable, blocks neither header reads nor Pause
// nor Close.
func TestFetchHoldsNoLock(t *testing.T) {
	fetching := make(chan struct{}, 1)
	release := make(chan struct{})
	headers := NewHeaders(
		&chaincfg.TestNet3Params,
		&dbMock{},
		&mocks.BlockchainMock{
			MockHeaders: func(int, int) (*blockchain.HeadersResult, error) {
				select {
				case fetching <- struct{}{}:
				default:
				}
				<-release
				return nil, errors.New("blockchain paused")
			},
		},
		(&logrus.Logger{}).WithField("group", "headers_test"),
	)
	require.NoError(t, headers.Initialize())
	select {
	case <-fetching:
	case <-time.After(5 * time.Second):
		require.Fail(t, "did not start fetching")
	}

	returned := make(chan struct{})
	go func() {
		_, _ = headers.HeaderByHeight(0)
		headers.Pause()
		_ = headers.Close()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		require.Fail(t, "blocked by the header fetch")
	}
	close(release)
}

// TestCloseDuringFetch checks that a batch fetched while Close ran is not
// written to the closed DB.
func TestCloseDuringFetch(t *testing.T) {
	previous := &wire.BlockHeader{}
	fetching := make(chan struct{}, 1)
	release := make(chan struct{})
	putHeader := make(chan int, 1)
	headers := NewHeaders(
		&chaincfg.TestNet3Params,
		&dbMock{
			tip: func() (int, error) { return 0, nil },
			headerByHeight: func(int) (*wire.BlockHeader, error) {
				return previous, nil
			},
			putHeader: func(height int, _ *wire.BlockHeader) error {
				putHeader <- height
				return nil
			},
		},
		&mocks.BlockchainMock{
			MockHeadersSubscribe: func(func(*types.Header)) {},
			MockHeaders: func(int, int) (*blockchain.HeadersResult, error) {
				select {
				case fetching <- struct{}{}:
				default:
				}
				<-release
				return &blockchain.HeadersResult{
					Headers: []*wire.BlockHeader{{PrevBlock: previous.BlockHash()}},
					Max:     10,
				}, nil
			},
		},
		(&logrus.Logger{}).WithField("group", "headers_test"),
	)
	didFinish := make(chan struct{})
	headers.testDownloadFinished = func() {
		close(didFinish)
	}
	require.NoError(t, headers.Initialize())
	<-fetching

	require.NoError(t, headers.Close())
	close(release)
	select {
	case <-didFinish:
	case <-time.After(5 * time.Second):
		require.Fail(t, "did not shut down")
	}
	require.Empty(t, putHeader)
}
