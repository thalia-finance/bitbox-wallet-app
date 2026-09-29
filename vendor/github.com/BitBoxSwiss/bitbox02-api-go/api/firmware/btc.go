// SPDX-License-Identifier: Apache-2.0

package firmware

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/BitBoxSwiss/bitbox02-api-go/api/firmware/messages"
	"github.com/BitBoxSwiss/bitbox02-api-go/util/errp"
	"github.com/BitBoxSwiss/bitbox02-api-go/util/semver"
	"github.com/btcsuite/btcd/address/v2/base58"
	"github.com/btcsuite/btcd/wire/v2"
	"google.golang.org/protobuf/proto"
)

const multisigNameMaxLen = 30

// nonAtomicQueryBTC is like nonAtomicQuery, but nested one level deeper.
func (device *Device) nonAtomicQueryBTC(request *messages.BTCRequest) (*messages.BTCResponse, error) {
	response, err := device.nonAtomicQuery(&messages.Request{
		Request: &messages.Request_Btc{
			Btc: request,
		},
	})
	if err != nil {
		return nil, err
	}
	btcResponse, ok := response.Response.(*messages.Response_Btc)
	if !ok {
		return nil, errp.New("unexpected reply")
	}
	return btcResponse.Btc, nil
}

// queryBTC is like query, but nested one level deeper.
func (device *Device) queryBTC(request *messages.BTCRequest) (*messages.BTCResponse, error) {
	return atomicQueriesValue(device, func() (*messages.BTCResponse, error) {
		return device.nonAtomicQueryBTC(request)
	})
}

// NewBTCScriptConfigSimple is a helper to construct the correct script config for simple script
// types.
func NewBTCScriptConfigSimple(typ messages.BTCScriptConfig_SimpleType) *messages.BTCScriptConfig {
	return &messages.BTCScriptConfig{
		Config: &messages.BTCScriptConfig_SimpleType_{
			SimpleType: typ,
		},
	}
}

// NewXPub parses an xpub string into an XPub protobuf message. The XPub version is not checked an
// discarded.
func NewXPub(xpub string) (*messages.XPub, error) {
	decoded, _, err := base58.CheckDecode(xpub)
	if err != nil {
		return nil, err
	}
	if len(decoded) != 77 {
		return nil, errp.New("invalid xpub length")
	}
	// CheckDecode shaves of one version byte, but we have 4...
	decoded = decoded[3:]
	depth, decoded := decoded[:1], decoded[1:]
	parentFP, decoded := decoded[:4], decoded[4:]
	childNum, decoded := decoded[:4], decoded[4:]
	chainCode, decoded := decoded[:32], decoded[32:]
	pubkey := decoded[:33]
	return &messages.XPub{
		Depth:             depth,
		ParentFingerprint: parentFP,
		ChildNum:          binary.BigEndian.Uint32(childNum),
		ChainCode:         chainCode,
		PublicKey:         pubkey,
	}, nil
}

// NewBTCScriptConfigMultisig is a helper to construct the a multisig script config.
func NewBTCScriptConfigMultisig(
	threshold uint32,
	xpubs []string,
	ourXPubIndex uint32,
) (*messages.BTCScriptConfig, error) {
	xpubsLen := uint32(len(xpubs))
	if xpubsLen < 2 || xpubsLen > 15 || threshold == 0 || threshold > xpubsLen {
		return nil, errors.New("2 <= m <= n <= 15 must hold (m = threshold, n = number of signers)")
	}
	xpubsConverted := make([]*messages.XPub, len(xpubs))
	for i, xpub := range xpubs {
		xpubConverted, err := NewXPub(xpub)
		if err != nil {
			return nil, err
		}
		xpubsConverted[i] = xpubConverted
	}

	scriptConfig := &messages.BTCScriptConfig{
		Config: &messages.BTCScriptConfig_Multisig_{
			Multisig: &messages.BTCScriptConfig_Multisig{
				Threshold:    threshold,
				Xpubs:        xpubsConverted,
				OurXpubIndex: ourXPubIndex,
			},
		},
	}
	return scriptConfig, nil
}

// NewBTCScriptConfigPolicy is a helper to construct the a BIP-388 wallet policy script config.
func NewBTCScriptConfigPolicy(policy string, keys []*messages.KeyOriginInfo) *messages.BTCScriptConfig {
	return &messages.BTCScriptConfig{
		Config: &messages.BTCScriptConfig_Policy_{
			Policy: &messages.BTCScriptConfig_Policy{
				Policy: policy,
				Keys:   keys,
			},
		},
	}
}

// BTCXPub queries the device for a btc, ltc, tbtc, tltc xpubs.
func (device *Device) BTCXPub(
	coin messages.BTCCoin,
	keypath []uint32,
	xpubType messages.BTCPubRequest_XPubType,
	display bool) (string, error) {
	request := &messages.Request{
		Request: &messages.Request_BtcPub{
			BtcPub: &messages.BTCPubRequest{
				Coin:    coin,
				Keypath: keypath,
				Output: &messages.BTCPubRequest_XpubType{
					XpubType: xpubType,
				},
				Display: display,
			},
		},
	}
	response, err := device.query(request)
	if err != nil {
		return "", err
	}
	pubResponse, ok := response.Response.(*messages.Response_Pub)
	if !ok {
		return "", errp.New("unexpected response")
	}
	return pubResponse.Pub.Pub, nil
}

// BTCXPubs queries the device for multiple xpubs at a time. On firmware <v9.24.0, this falls back
// to calling `BTCXPub()` for each keypath.
func (device *Device) BTCXPubs(
	coin messages.BTCCoin,
	keypaths [][]uint32,
	xpubType messages.BTCXpubsRequest_XPubType) ([]string, error) {
	keypathMsgs := make([]*messages.Keypath, len(keypaths))
	if !device.version.AtLeast(semver.NewSemVer(9, 24, 0)) {
		// Fallback to fetching them one-by-one on older firmware.
		xpubTypeConverted, ok := map[messages.BTCXpubsRequest_XPubType]messages.BTCPubRequest_XPubType{
			messages.BTCXpubsRequest_XPUB: messages.BTCPubRequest_XPUB,
			messages.BTCXpubsRequest_TPUB: messages.BTCPubRequest_TPUB,
		}[xpubType]
		if !ok {
			return nil, errp.New("unrecongized xpubType")
		}
		xpubs := make([]string, len(keypaths))
		for i, keypath := range keypaths {
			xpub, err := device.BTCXPub(coin, keypath, xpubTypeConverted, false)
			if err != nil {
				return nil, err
			}
			xpubs[i] = xpub
		}
		return xpubs, nil
	}

	for i, keypath := range keypaths {
		keypathMsgs[i] = &messages.Keypath{Keypath: keypath}
	}
	request := &messages.BTCRequest{
		Request: &messages.BTCRequest_Xpubs{
			Xpubs: &messages.BTCXpubsRequest{
				Coin:     coin,
				XpubType: xpubType,
				Keypaths: keypathMsgs,
			},
		},
	}
	response, err := device.queryBTC(request)
	if err != nil {
		return nil, err
	}

	pubsResponse, ok := response.Response.(*messages.BTCResponse_Pubs)
	if !ok {
		return nil, errp.New("unexpected response")
	}
	return pubsResponse.Pubs.Pubs, nil
}

// BTCAddress queries the device for a btc, ltc, tbtc, tltc address.
func (device *Device) BTCAddress(
	coin messages.BTCCoin,
	keypath []uint32,
	scriptConfig *messages.BTCScriptConfig,
	display bool) (string, error) {
	request := &messages.Request{
		Request: &messages.Request_BtcPub{
			BtcPub: &messages.BTCPubRequest{
				Coin:    coin,
				Keypath: keypath,
				Output: &messages.BTCPubRequest_ScriptConfig{
					ScriptConfig: scriptConfig,
				},
				Display: display,
			},
		},
	}
	response, err := device.query(request)
	if err != nil {
		return "", err
	}
	pubResponse, ok := response.Response.(*messages.Response_Pub)
	if !ok {
		return "", errp.New("unexpected response")
	}
	return pubResponse.Pub.Pub, nil
}

func (device *Device) nonAtomicQueryBtcSign(request proto.Message) (
	*messages.BTCSignNextResponse, error) {
	response, err := device.nonAtomicQuery(request)
	if err != nil {
		return nil, err
	}
	next, ok := response.Response.(*messages.Response_BtcSignNext)
	if !ok {
		return nil, errp.New("unexpected response")
	}
	return next.BtcSignNext, nil
}

func (device *Device) nonAtomicNestedQueryBtcSign(request *messages.BTCRequest) (
	*messages.BTCSignNextResponse, error) {
	response, err := device.nonAtomicQueryBTC(request)
	if err != nil {
		return nil, err
	}
	next, ok := response.Response.(*messages.BTCResponse_SignNext)
	if !ok {
		return nil, errp.New("unexpected response")
	}
	return next.SignNext, nil
}

func isTaproot(sc *messages.BTCScriptConfigWithKeypath) bool {
	switch config := sc.ScriptConfig.Config.(type) {
	case *messages.BTCScriptConfig_SimpleType_:
		return config.SimpleType == messages.BTCScriptConfig_P2TR
	case *messages.BTCScriptConfig_Policy_:
		return strings.HasPrefix(config.Policy.GetPolicy(), "tr(")
	default:
		return false
	}
}

// BTCSignNeedsPrevTxs returns true if the PrevTx field in BTCTxInput needs to be populated before
// calling BTCSign(). This is the case if there are any non-taproot inputs in the transaction to be
// signed.
func BTCSignNeedsPrevTxs(scriptConfigs []*messages.BTCScriptConfigWithKeypath) bool {
	for _, sc := range scriptConfigs {
		if !isTaproot(sc) {
			return true
		}
	}
	return false
}

// BTCPrevTx is the transaction referenced by an input.
type BTCPrevTx struct {
	Version  uint32
	Inputs   []*messages.BTCPrevTxInputRequest
	Outputs  []*messages.BTCPrevTxOutputRequest
	Locktime uint32
}

// NewBTCPrevTxFromBtcd converts a btcd transaction to a BTCPrevTx.
func NewBTCPrevTxFromBtcd(tx *wire.MsgTx) *BTCPrevTx {
	prevTxInputs := make([]*messages.BTCPrevTxInputRequest, len(tx.TxIn))
	for prevInputIndex, prevTxIn := range tx.TxIn {
		prevTxInputs[prevInputIndex] = &messages.BTCPrevTxInputRequest{
			PrevOutHash:     prevTxIn.PreviousOutPoint.Hash[:],
			PrevOutIndex:    prevTxIn.PreviousOutPoint.Index,
			SignatureScript: prevTxIn.SignatureScript,
			Sequence:        prevTxIn.Sequence,
		}
	}
	prevTxOuputs := make([]*messages.BTCPrevTxOutputRequest, len(tx.TxOut))
	for prevOutputIndex, prevTxOut := range tx.TxOut {
		prevTxOuputs[prevOutputIndex] = &messages.BTCPrevTxOutputRequest{
			Value:        uint64(prevTxOut.Value),
			PubkeyScript: prevTxOut.PkScript,
		}
	}

	return &BTCPrevTx{
		Version:  uint32(tx.Version),
		Inputs:   prevTxInputs,
		Outputs:  prevTxOuputs,
		Locktime: tx.LockTime,
	}
}

// BTCTxInput contains the data needed to sign an input.
type BTCTxInput struct {
	Input *messages.BTCSignInputRequest
	// PrevTx must be the transaction referenced by Input.PrevOutHash. Can be nil if
	// `BTCSignNeedsPrevTxs()` returns false.
	PrevTx *BTCPrevTx
	// Required for silent payment address verification.
	//
	// Public key according to
	// https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki#user-content-Inputs_For_Shared_Secret_Derivation.
	// Must be 33 bytes for a regular pubkey, and 32 bytes in case of a Taproot x-only output
	// pubkey.
	//
	// IMPORTANT: for Taproot inputs, you must provide the 32 byte x-only pubkey, not a 33 byte
	// pubkey, otherwise the parity of the Y coordinate could be wrong.
	BIP352Pubkey []byte
}

// BTCTx is the data needed to sign a btc transaction.
type BTCTx struct {
	Version         uint32
	Inputs          []*BTCTxInput
	Outputs         []*messages.BTCSignOutputRequest
	Locktime        uint32
	PaymentRequests []*messages.BTCPaymentRequestRequest
	// Bip322Message, when non-nil, switches the firmware into BIP-322
	// message-signing mode (see BTCSignInitRequest.bip322_message).
	// Version must be 0, Locktime must be 0, and there must be one
	// input + one OP_RETURN output. The firmware uses the BIP-322
	// sighash instead of the standard BIP-143/341 one.
	Bip322Message []byte
	// MuSig2 must be set if any input carries a MuSig2 context and selects
	// the MuSig2 phase of the call. The device's contributions are returned
	// in BTCSignResult.MuSig2Results.
	MuSig2 *BTCMuSig2Options
}

// BTCSignResult is the result of `BTCSign()`.
type BTCSignResult struct {
	// Signatures contains the input signatures. One 64 byte signature per input.
	Signatures [][]byte
	// GeneratedOutputs contains the outputs generated (silent payments). The map key is the input
	// index, the map value is the generated pkScript.
	GeneratedOutputs map[int][]byte
	// MuSig2SessionID is the session ID the device assigned to the MuSig2 call. After a NONCE
	// call, it must be passed to the SIGN call.
	MuSig2SessionID []byte
	// MuSig2Results contains the device's contribution to each MuSig2 context it was not asked
	// to skip. The Signatures entry of a MuSig2 input is always empty.
	MuSig2Results map[BTCMuSig2Context]*messages.BTCMuSig2Result
}

func (device *Device) nonAtomicBTCSign(
	coin messages.BTCCoin,
	scriptConfigs []*messages.BTCScriptConfigWithKeypath,
	outputScriptConfigs []*messages.BTCScriptConfigWithKeypath,
	tx *BTCTx,
	formatUnit messages.BTCSignInitRequest_FormatUnit,
) (*BTCSignResult, error) {
	generatedOutputs := map[int][]byte{}
	if !device.version.AtLeast(semver.NewSemVer(9, 4, 0)) {
		return nil, UnsupportedError("9.4.0")
	}
	if !device.version.AtLeast(semver.NewSemVer(9, 10, 0)) {
		for _, sc := range scriptConfigs {
			if isTaproot(sc) {
				return nil, UnsupportedError("9.10.0")
			}
		}
	}

	if !device.version.AtLeast(semver.NewSemVer(9, 24, 0)) {
		if slices.ContainsFunc(tx.Outputs, func(output *messages.BTCSignOutputRequest) bool {
			return output.Type == messages.BTCOutputType_OP_RETURN
		}) {
			return nil, UnsupportedError("9.24.0")
		}
	}

	containsSilentPaymentOutputs := false
	for _, output := range tx.Outputs {
		if output.SilentPayment != nil {
			containsSilentPaymentOutputs = true
			break
		}
	}

	if containsSilentPaymentOutputs && !device.version.AtLeast(semver.NewSemVer(9, 21, 0)) {
		return nil, UnsupportedError("9.21.0")
	}

	if len(outputScriptConfigs) > 0 && !device.version.AtLeast(semver.NewSemVer(9, 22, 0)) {
		return nil, UnsupportedError("9.22.0")
	}

	muSig2, err := newMuSig2Session(tx)
	if err != nil {
		return nil, err
	}
	if muSig2 != nil {
		if err := device.nonAtomicRequireBTCMuSig2(); err != nil {
			return nil, err
		}
	}

	// Every response can carry a MuSig2 contribution, so all of them are
	// routed through these.
	query := func(request proto.Message) (*messages.BTCSignNextResponse, error) {
		next, err := device.nonAtomicQueryBtcSign(request)
		if err != nil {
			return nil, err
		}
		return next, muSig2.collect(next)
	}
	nestedQuery := func(request *messages.BTCRequest) (*messages.BTCSignNextResponse, error) {
		next, err := device.nonAtomicNestedQueryBtcSign(request)
		if err != nil {
			return nil, err
		}
		return next, muSig2.collect(next)
	}

	signatures := make([][]byte, len(tx.Inputs))
	next, err := query(&messages.Request{
		Request: &messages.Request_BtcSignInit{
			BtcSignInit: &messages.BTCSignInitRequest{
				Coin:                         coin,
				ScriptConfigs:                scriptConfigs,
				Version:                      tx.Version,
				NumInputs:                    uint32(len(tx.Inputs)),
				NumOutputs:                   uint32(len(tx.Outputs)),
				Locktime:                     tx.Locktime,
				FormatUnit:                   formatUnit,
				ContainsSilentPaymentOutputs: containsSilentPaymentOutputs,
				OutputScriptConfigs:          outputScriptConfigs,
				Bip322Message:                tx.Bip322Message,
				Musig2:                       muSig2.init(),
			}}})
	if err != nil {
		return nil, err
	}
	if err := muSig2.acknowledge(next); err != nil {
		return nil, err
	}

	isInputsPass2 := false
	for {
		switch next.Type {
		case messages.BTCSignNextResponse_INPUT:
			inputIndex := next.Index
			if inputIndex >= uint32(len(tx.Inputs)) {
				return nil, errp.New("input index out of bounds")
			}
			if signatures[inputIndex] != nil {
				return nil, errp.New("input already signed")
			}
			input := tx.Inputs[inputIndex].Input

			inputIsSchnorr := isTaproot(scriptConfigs[input.ScriptConfigIndex])

			// A MuSig2 input yields a MuSig2 contribution instead of a signature, and a
			// MuSig2 nonce round yields no signature at all.
			expectSignature := isInputsPass2 && len(input.Musig2) == 0 && !muSig2.nonceRound()

			// Anti-Klepto protocol not supported yet for Schnorr signatures.
			performAntiklepto := expectSignature && !inputIsSchnorr

			var hostNonce []byte
			if performAntiklepto {
				nonce, err := generateHostNonce()
				if err != nil {
					return nil, err
				}
				hostNonce = nonce
				input.HostNonceCommitment = &messages.AntiKleptoHostNonceCommitment{
					Commitment: antikleptoHostCommit(hostNonce),
				}
			}
			next, err = query(&messages.Request{
				Request: &messages.Request_BtcSignInput{
					BtcSignInput: input,
				}})
			if err != nil {
				return nil, err
			}

			if performAntiklepto {
				if next.Type != messages.BTCSignNextResponse_HOST_NONCE || next.AntiKleptoSignerCommitment == nil {
					return nil, errp.New("unexpected response; expected signer nonce commitment")
				}
				signerCommitment := next.AntiKleptoSignerCommitment.Commitment
				next, err = nestedQuery(
					&messages.BTCRequest{
						Request: &messages.BTCRequest_AntikleptoSignature{
							AntikleptoSignature: &messages.AntiKleptoSignatureRequest{
								HostNonce: hostNonce,
							},
						},
					})
				if err != nil {
					return nil, err
				}
				err := antikleptoVerify(
					hostNonce,
					signerCommitment,
					next.Signature,
				)
				if err != nil {
					return nil, err
				}
			}
			if expectSignature {
				if !next.HasSignature {
					return nil, errp.New("unexpected response; expected signature")
				}
				if len(next.Signature) != 64 {
					return nil, errp.New("signature must be 64 bytes")
				}
				if !inputIsSchnorr && !performAntiklepto {
					if err := validateCompactECDSASignature(next.Signature); err != nil {
						return nil, err
					}
				}
				signatures[inputIndex] = next.Signature
			}

			if inputIndex+1 == uint32(len(tx.Inputs)) {
				isInputsPass2 = true
			}
		case messages.BTCSignNextResponse_PREVTX_INIT:
			prevtx := tx.Inputs[next.Index].PrevTx
			next, err = nestedQuery(
				&messages.BTCRequest{
					Request: &messages.BTCRequest_PrevtxInit{
						PrevtxInit: &messages.BTCPrevTxInitRequest{
							Version:    prevtx.Version,
							NumInputs:  uint32(len(prevtx.Inputs)),
							NumOutputs: uint32(len(prevtx.Outputs)),
							Locktime:   prevtx.Locktime,
						},
					},
				})
			if err != nil {
				return nil, err
			}
		case messages.BTCSignNextResponse_PREVTX_INPUT:
			prevtxInput := tx.Inputs[next.Index].PrevTx.Inputs[next.PrevIndex]
			next, err = nestedQuery(
				&messages.BTCRequest{
					Request: &messages.BTCRequest_PrevtxInput{
						PrevtxInput: prevtxInput,
					},
				})
			if err != nil {
				return nil, err
			}
		case messages.BTCSignNextResponse_PREVTX_OUTPUT:
			prevtxOutput := tx.Inputs[next.Index].PrevTx.Outputs[next.PrevIndex]
			next, err = nestedQuery(
				&messages.BTCRequest{
					Request: &messages.BTCRequest_PrevtxOutput{
						PrevtxOutput: prevtxOutput,
					},
				})
			if err != nil {
				return nil, err
			}
		case messages.BTCSignNextResponse_OUTPUT:
			outputIndex := next.Index
			next, err = query(&messages.Request{
				Request: &messages.Request_BtcSignOutput{
					BtcSignOutput: tx.Outputs[outputIndex],
				}})
			if err != nil {
				return nil, err
			}
			if next.GeneratedOutputPkscript != nil {
				generatedOutputs[int(outputIndex)] = next.GeneratedOutputPkscript
				err := silentPaymentOutputVerify(
					tx,
					int(outputIndex),
					next.SilentPaymentDleqProof,
					next.GeneratedOutputPkscript,
				)
				if err != nil {
					return nil, err
				}
			}
		case messages.BTCSignNextResponse_PAYMENT_REQUEST:
			paymentRequestIndex := next.Index
			if int(paymentRequestIndex) >= len(tx.PaymentRequests) {
				return nil, errp.New("payment request index out of bounds")
			}
			paymentRequest := tx.PaymentRequests[paymentRequestIndex]
			next, err = nestedQuery(
				&messages.BTCRequest{
					Request: &messages.BTCRequest_PaymentRequest{
						PaymentRequest: paymentRequest,
					},
				},
			)
			if err != nil {
				return nil, err
			}
		case messages.BTCSignNextResponse_MUSIG2_NONCES:
			noncesRequest, err := muSig2.noncesRequest(next.Index, next.Musig2Index)
			if err != nil {
				return nil, err
			}
			next, err = nestedQuery(
				&messages.BTCRequest{
					Request: &messages.BTCRequest_Musig2Nonces{
						Musig2Nonces: noncesRequest,
					},
				},
			)
			if err != nil {
				return nil, err
			}
		case messages.BTCSignNextResponse_DONE:
			for index, signature := range signatures {
				// MuSig2 inputs and nonce rounds yield no signature, their
				// contributions are checked by muSig2.done below.
				if muSig2.nonceRound() || len(tx.Inputs[index].Input.Musig2) != 0 {
					continue
				}
				if len(signature) == 0 {
					return nil, errp.New("missing input signature")
				}
			}
			if err := muSig2.done(next); err != nil {
				return nil, err
			}
			result := &BTCSignResult{
				Signatures:       signatures,
				GeneratedOutputs: generatedOutputs,
			}
			if muSig2 != nil {
				result.MuSig2SessionID = muSig2.sessionID
				result.MuSig2Results = muSig2.results
			}
			return result, nil
		default:
			// Without this, a request type we do not know would be
			// answered with nothing and loop forever while holding
			// the device lock.
			return nil, errp.Newf("unexpected sign request type %v",
				next.Type)
		}
	}
}

// BTCSign signs a bitcoin or bitcoin-like transaction. Firmware v9.4.0 or newer is required to
// ensure anti-klepto protection for ECDSA signatures. The previous transactions of the inputs need
// to be provided if `BTCSignNeedsPrevTxs()` returns true.
func (device *Device) BTCSign(
	coin messages.BTCCoin,
	scriptConfigs []*messages.BTCScriptConfigWithKeypath,
	outputScriptConfigs []*messages.BTCScriptConfigWithKeypath,
	tx *BTCTx,
	formatUnit messages.BTCSignInitRequest_FormatUnit,
) (*BTCSignResult, error) {
	return atomicQueriesValue(device, func() (*BTCSignResult, error) {
		return device.nonAtomicBTCSign(
			coin,
			scriptConfigs,
			outputScriptConfigs,
			tx,
			formatUnit,
		)
	})
}

// BTCIsScriptConfigRegistered returns true if the script config / account is already registered.
func (device *Device) BTCIsScriptConfigRegistered(
	coin messages.BTCCoin,
	scriptConfig *messages.BTCScriptConfig,
	keypathAccount []uint32,
) (bool, error) {
	request := &messages.BTCRequest{
		Request: &messages.BTCRequest_IsScriptConfigRegistered{
			IsScriptConfigRegistered: &messages.BTCIsScriptConfigRegisteredRequest{
				Registration: &messages.BTCScriptConfigRegistration{
					Coin:         coin,
					ScriptConfig: scriptConfig,
					Keypath:      keypathAccount,
				},
			},
		},
	}
	response, err := device.queryBTC(request)
	if err != nil {
		return false, err
	}
	r, ok := response.Response.(*messages.BTCResponse_IsScriptConfigRegistered)
	if !ok {
		return false, errp.New("unexpected response")
	}
	return r.IsScriptConfigRegistered.IsRegistered, nil
}

// BTCRegisterScriptConfig returns true if the script config / account is already registered.
func (device *Device) BTCRegisterScriptConfig(
	coin messages.BTCCoin,
	scriptConfig *messages.BTCScriptConfig,
	keypathAccount []uint32,
	name string,
) error {
	name = strings.TrimSpace(name)
	if len(name) > multisigNameMaxLen {
		return fmt.Errorf("name must be %d chars or less", multisigNameMaxLen)
	}
	request := &messages.BTCRequest{
		Request: &messages.BTCRequest_RegisterScriptConfig{
			RegisterScriptConfig: &messages.BTCRegisterScriptConfigRequest{
				Registration: &messages.BTCScriptConfigRegistration{
					Coin:         coin,
					ScriptConfig: scriptConfig,
					Keypath:      keypathAccount,
				},
				Name: name,
			},
		},
	}
	response, err := device.queryBTC(request)
	if err != nil {
		return err
	}
	_, ok := response.Response.(*messages.BTCResponse_Success)
	if !ok {
		return errp.New("unexpected response")
	}
	return nil
}

// BTCSignMessageResult is the result of `BTCSignMessage()`.
type BTCSignMessageResult struct {
	// Signature is the 64 byte raw signature. Only populated for
	// non-taproot script configs (P2WPKH, P2WPKH-P2SH).
	Signature []byte
	// RecID is the recoverable ID. Only populated for non-taproot
	// script configs.
	RecID byte
	// ElectrumSig65 is the 65 byte signature in Electrum format. Only
	// populated for non-taproot script configs.
	ElectrumSig65 []byte
	// Bip322Signature carries the firmware's BIP-322 simple-encoded
	// signature for P2TR script configs (3-byte ASCII variant prefix
	// "smp" + a serialized witness containing a single 64-byte
	// Schnorr signature). For non-taproot script configs this is nil.
	//
	// Taproot sign-message uses a different signing path on the
	// device (`sign_bip322_p2tr` in the firmware): it skips the
	// anti-klepto handshake and produces a Schnorr signature against
	// the BIP-322 sighash. The Electrum legacy format doesn't apply,
	// so the wire bytes are surfaced verbatim for the caller to base
	// 64-encode or hand directly to a BIP-322 verifier.
	Bip322Signature []byte
}

func (device *Device) nonAtomicBTCSignMessage(
	coin messages.BTCCoin,
	scriptConfig *messages.BTCScriptConfigWithKeypath,
	message []byte,
) (*BTCSignMessageResult, error) {
	taproot := isTaproot(scriptConfig)
	if taproot && !device.version.AtLeast(semver.NewSemVer(9, 26, 1)) {
		return nil, UnsupportedError("9.26.1")
	}
	if !device.version.AtLeast(semver.NewSemVer(9, 5, 0)) {
		return nil, UnsupportedError("9.5.0")
	}

	// The firmware's P2TR sign-message path produces a Schnorr signature
	// and doesn't engage in the anti-klepto handshake (the nonce is derived
	// deterministically inside the Schnorr signer). If we send a host-nonce
	// commitment the firmware still ignores it and replies with the
	// SignMessage response directly, which would trip the
	// antiklepto-signer-commitment type assertion below — so skip
	// antiklepto entirely for taproot.
	var hostNonceCommitment *messages.AntiKleptoHostNonceCommitment
	var hostNonce []byte

	if !taproot {
		var err error
		hostNonce, err = generateHostNonce()
		if err != nil {
			return nil, err
		}
		hostNonceCommitment = &messages.AntiKleptoHostNonceCommitment{
			Commitment: antikleptoHostCommit(hostNonce),
		}
	}

	request := &messages.BTCRequest{
		Request: &messages.BTCRequest_SignMessage{
			SignMessage: &messages.BTCSignMessageRequest{
				Coin:                coin,
				ScriptConfig:        scriptConfig,
				Msg:                 message,
				HostNonceCommitment: hostNonceCommitment,
			},
		},
	}
	response, err := device.nonAtomicQueryBTC(request)
	if err != nil {
		return nil, err
	}

	var signature []byte
	if !taproot {
		signerCommitment, ok := response.Response.(*messages.BTCResponse_AntikleptoSignerCommitment)
		if !ok {
			return nil, errp.New("unexpected response")
		}
		response, err := device.nonAtomicQueryBTC(&messages.BTCRequest{
			Request: &messages.BTCRequest_AntikleptoSignature{
				AntikleptoSignature: &messages.AntiKleptoSignatureRequest{
					HostNonce: hostNonce,
				},
			},
		})
		if err != nil {
			return nil, err
		}

		signResponse, ok := response.Response.(*messages.BTCResponse_SignMessage)
		if !ok {
			return nil, errp.New("unexpected response")
		}
		signature = signResponse.SignMessage.Signature
		err = antikleptoVerify(
			hostNonce,
			signerCommitment.AntikleptoSignerCommitment.Commitment,
			signature[:64],
		)
		if err != nil {
			return nil, err
		}
	} else {
		signResponse, ok := response.Response.(*messages.BTCResponse_SignMessage)
		if !ok {
			return nil, errp.New("unexpected response")
		}
		signature = signResponse.SignMessage.Signature
	}

	if taproot {
		// Firmware returned the BIP-322 simple-encoded signature
		// verbatim: 3-byte "smp" ASCII prefix + serialized 64-byte
		// Schnorr witness. The Electrum 65-byte transformation
		// doesn't apply.
		return &BTCSignMessageResult{
			Bip322Signature: signature,
		}, nil
	}

	sig, recID := signature[:64], signature[64]
	// See https://github.com/spesmilo/electrum/blob/84dc181b6e7bb20e88ef6b98fb8925c5f645a765/electrum/ecc.py#L521-L523
	const compressed = 4 // BitBox02 uses only compressed pubkeys
	electrumSig65 := append([]byte{27 + compressed + recID}, sig...)
	return &BTCSignMessageResult{
		Signature:     sig,
		RecID:         recID,
		ElectrumSig65: electrumSig65,
	}, nil
}

// BTCSignMessage signs a Bitcoin message. Firmware v9.5.0 or newer is required to ensure
// anti-klepto protection.
func (device *Device) BTCSignMessage(
	coin messages.BTCCoin,
	scriptConfig *messages.BTCScriptConfigWithKeypath,
	message []byte,
) (*BTCSignMessageResult, error) {
	return atomicQueriesValue(device, func() (*BTCSignMessageResult, error) {
		return device.nonAtomicBTCSignMessage(coin, scriptConfig, message)
	})
}
