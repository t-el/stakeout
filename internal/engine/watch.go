package engine

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// queue serializes reviews per file: a change that arrives while a file is
// being reviewed marks it dirty and it is reviewed again afterwards.
type queue struct {
	mu    sync.Mutex
	state map[string]bool // path -> dirty (present means running)
	jobs  chan string
}

func newQueue() *queue {
	return &queue{state: map[string]bool{}, jobs: make(chan string, 1024)}
}

func (q *queue) add(ctx context.Context, p string) {
	q.mu.Lock()
	if _, running := q.state[p]; running {
		q.state[p] = true
		q.mu.Unlock()
		return
	}
	q.state[p] = false
	q.mu.Unlock()
	q.send(ctx, p)
}

func (q *queue) done(ctx context.Context, p string) {
	q.mu.Lock()
	if q.state[p] {
		q.state[p] = false
		q.mu.Unlock()
		q.send(ctx, p)
		return
	}
	delete(q.state, p)
	q.mu.Unlock()
}

func (q *queue) send(ctx context.Context, p string) {
	select {
	case q.jobs <- p:
	case <-ctx.Done():
	default:
		go func() {
			select {
			case q.jobs <- p:
			case <-ctx.Done():
			}
		}()
	}
}

// Watch monitors the tree until ctx is cancelled, reviewing files after they
// change. Changes are debounced per file.
func (e *Engine) Watch(ctx context.Context) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer w.Close()

	q := newQueue()
	debounce := time.Duration(e.cfg.DebounceMS) * time.Millisecond
	var (
		tmu    sync.Mutex
		timers = map[string]*time.Timer{}
	)
	schedule := func(p string) {
		if _, ok := e.rel(p); !ok {
			return
		}
		tmu.Lock()
		defer tmu.Unlock()
		if t, ok := timers[p]; ok {
			t.Reset(debounce)
			return
		}
		timers[p] = time.AfterFunc(debounce, func() {
			tmu.Lock()
			delete(timers, p)
			tmu.Unlock()
			q.add(ctx, p)
		})
	}

	var wg sync.WaitGroup
	for i := 0; i < e.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case p := <-q.jobs:
					if _, err := e.reviewFile(ctx, p); err != nil && ctx.Err() == nil {
						rel, _ := e.rel(p)
						e.emit(Event{Kind: EventError, File: rel, Message: err.Error()})
					}
					q.done(ctx, p)
				}
			}
		}()
	}

	dirs := e.addTree(w, e.root, nil)
	e.emit(Event{Kind: EventInfo, Message: "watching " + e.root + " (" + fmt.Sprint(dirs) + " directories)"})

	defer func() {
		tmu.Lock()
		for _, t := range timers {
			t.Stop()
		}
		tmu.Unlock()
		wg.Wait()
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err, ok := <-w.Errors:
			if !ok {
				return nil
			}
			e.emit(Event{Kind: EventError, Message: "watcher: " + err.Error()})
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			if ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Remove|fsnotify.Rename) == 0 {
				continue
			}
			if ev.Op&fsnotify.Create != 0 {
				if fi, err := os.Lstat(ev.Name); err == nil && fi.IsDir() {
					e.addTree(w, ev.Name, schedule)
					continue
				}
			}
			schedule(ev.Name)
		}
	}
}

// addTree registers dir and its non-excluded subdirectories with the watcher
// and calls found for every reviewable file it encounters. It returns the
// number of directories added.
func (e *Engine) addTree(w *fsnotify.Watcher, dir string, found func(string)) int {
	n := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			e.emit(Event{Kind: EventError, Message: err.Error()})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if e.skipDir(p) {
				return filepath.SkipDir
			}
			if err := w.Add(p); err != nil {
				e.emit(Event{Kind: EventError, Message: "cannot watch " + p + ": " + err.Error() + " (raise fs.inotify.max_user_watches or add excludes)"})
				return nil
			}
			n++
			return nil
		}
		if found != nil && d.Type().IsRegular() {
			found(p)
		}
		return nil
	})
	return n
}
