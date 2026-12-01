// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestOwnedDomainsWarmer_StaleLaneExitKeepsLaterRunCancellable(t *testing.T) {
	for _, lane := range []struct {
		name string
		run  func(*OwnedDomainsWarmer, context.Context, uint64)
	}{
		{"batch", (*OwnedDomainsWarmer).runBatchLoop},
		{"drip", (*OwnedDomainsWarmer).runDripLoop},
	} {
		t.Run(lane.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				type lookup struct {
					did string
					ctx context.Context
				}
				lookups := make(chan lookup, 4)
				release := make(chan struct{})
				w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
					Sender: &WarmupSender{
						seedAddresses: []string{"seed@receiver.test"},
						memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
							lookups <- lookup{did, ctx}
							<-ctx.Done()
							<-release
							return nil, ctx.Err()
						},
					},
					OurDomainDIDs: []string{"did:plc:first", "did:plc:second"},
					DripInterval:  time.Millisecond, DripJitter: time.Nanosecond,
					BatchInterval: time.Hour, BatchGrace: time.Hour,
				})
				parent1, cancel1 := context.WithCancel(t.Context())
				parent2, cancel2 := context.WithCancel(t.Context())
				parent3, cancel3 := context.WithCancel(t.Context())
				defer func() {
					cancel1()
					cancel2()
					cancel3()
					w.Stop()
					close(release)
					synctest.Wait()
				}()
				next := func() lookup {
					t.Helper()
					select {
					case got := <-lookups:
						return got
					case <-time.After(5 * time.Millisecond):
						t.Fatal("drip did not reach member lookup")
						return lookup{}
					}
				}

				w.Start(parent1)
				first := next()
				w.mu.Lock()
				oldGeneration := w.generation
				w.mu.Unlock()
				w.Stop()
				if first.ctx.Err() != context.Canceled {
					t.Fatal("Stop did not cancel the first run")
				}

				// The first lookup remains in flight while the next run starts.
				w.Start(parent2)
				second := next()
				if first.did != "did:plc:first" || second.did != "did:plc:second" {
					t.Fatalf("restart lost drip rotation: %s, %s", first.did, second.did)
				}
				lane.run(w, first.ctx, oldGeneration)
				w.Start(parent3)
				time.Sleep(2 * time.Millisecond)
				synctest.Wait()
				select {
				case extra := <-lookups:
					t.Fatalf("stale exit allowed a duplicate run for %s", extra.did)
				default:
				}
				w.Stop()
				w.Stop()
				if second.ctx.Err() != context.Canceled {
					t.Fatal("stale exit discarded the current cancellation handle")
				}
			})
		})
	}
}

func TestOwnedDomainsWarmer_CancelledParentKeepsInFlightRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lookups := make(chan context.Context, 2)
		release := make(chan struct{})
		w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
			Sender: &WarmupSender{
				seedAddresses: []string{"seed@receiver.test"},
				memberLookup: func(ctx context.Context, _ string) (*MemberWithDomains, error) {
					lookups <- ctx
					<-ctx.Done()
					<-release
					return nil, ctx.Err()
				},
			},
			OurDomainDIDs: []string{"did:plc:first"},
			DripInterval:  time.Millisecond, DripJitter: time.Nanosecond,
		})
		parent1, cancel1 := context.WithCancel(t.Context())
		parent2, cancel2 := context.WithCancel(t.Context())
		defer func() {
			cancel1()
			cancel2()
			w.Stop()
			close(release)
			synctest.Wait()
		}()
		w.Start(parent1)
		select {
		case <-lookups:
		case <-time.After(5 * time.Millisecond):
			t.Fatal("drip did not reach member lookup")
		}
		cancel1()
		w.Start(parent2)
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		select {
		case <-lookups:
			t.Fatal("cancelled parent allowed a second run before loop exit")
		default:
		}
	})
}
