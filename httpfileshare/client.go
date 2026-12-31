package httpfileshare

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic" // For atomic operations on progress counters
	"time"

	"github.com/klauspost/compress/zstd" // For Zstd decompression
	"github.com/threatexpert/gonc/v2/misc"
)

// LogLevel defines the verbosity of logging.
type LogLevel int

const (
	// LogLevelSilent suppresses all logging.
	LogLevelSilent LogLevel = iota
	// LogLevelError logs only errors.
	LogLevelError
	// LogLevelRepair logs errors and repair/re-download decisions.
	LogLevelRepair
	// LogLevelInfo logs informational messages and errors.
	LogLevelInfo
	// LogLevelVerbose logs all messages including verbose debug info.
	LogLevelVerbose
)

// ClientConfig holds the client configuration for downloads.
type ClientConfig struct {
	ServerURL              string
	LocalDir               string
	Concurrency            int
	Overwrite              bool
	Exclude                []string
	Include                []string
	Resume                 bool
	DryRun                 bool
	Verbose                bool     // This will now control LogLevelVerbose if true
	LogLevel               LogLevel // New field for controlling log verbosity
	LoggerOutput           io.Writer
	ProgressOutput         io.Writer
	ProgressUpdateInterval time.Duration
	NoCompress             bool
}

// Client represents our download client.
type Client struct {
	config ClientConfig
	// infoLogger logs general information, controlled by LogLevel
	infoLogger *log.Logger
	// errorLogger logs critical errors, usually always enabled
	errorLogger *log.Logger
	queue       chan FileInfo // Channel for files to download
	wg          sync.WaitGroup

	absLocalDownloadRoot string

	progressTracker       *DownloadProgress
	linkCreationAvailable bool
	receiveActions        map[string]ReceiveAction
}

// DownloadProgress tracks the overall download progress.
type DownloadProgress struct {
	totalFiles      atomic.Int64 // Total number of files to download
	filesDownloaded atomic.Int64 // Number of files completed
	totalBytes      atomic.Int64 // Total bytes expected from all files
	bytesDownloaded atomic.Int64 // Total bytes downloaded so far

	bytesDownloadedLastInterval atomic.Int64 // Bytes downloaded since last speed calculation
	lastSpeedCalcTime           atomic.Int64 // UnixNano timestamp of last speed calculation

	mu             sync.Mutex    // Protects console updates
	progressOutput io.Writer     // The writer to send progress updates to
	lastUpdateTime time.Time     // Last time progress was printed
	updateInterval time.Duration // Desired update frequency
}

// NewDownloadProgress initializes a new progress tracker.
func NewDownloadProgress(output io.Writer, updateInterval time.Duration) *DownloadProgress {
	p := &DownloadProgress{
		progressOutput:    output,
		lastUpdateTime:    time.Now(),
		updateInterval:    updateInterval,
		lastSpeedCalcTime: atomic.Int64{},
	}
	p.bytesDownloadedLastInterval.Store(0)
	p.lastSpeedCalcTime.Store(time.Now().UnixNano()) // Initialize
	return p
}

// IncrementTotalFiles adds to the total count of files to be processed.
func (p *DownloadProgress) IncrementTotalFiles() {
	p.totalFiles.Add(1)
}

// AddTotalBytes adds to the total expected bytes.
func (p *DownloadProgress) AddTotalBytes(size int64) {
	p.totalBytes.Add(size)
}

// AddBytesDownloaded increments bytes for the overall download.
func (p *DownloadProgress) AddBytesDownloaded(n int64) {
	p.bytesDownloaded.Add(n)
}

func (p *DownloadProgress) AddBytesCopied(n int64) {
	p.bytesDownloaded.Add(n)
	p.bytesDownloadedLastInterval.Add(n) // Add to interval counter for speed
}

// FileCompleted increments the count of downloaded files.
func (p *DownloadProgress) FileCompleted() {
	p.filesDownloaded.Add(1)
}

// PrintProgress updates the console with current progress, rate-limited.
func (p *DownloadProgress) PrintProgress(force, ended bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Rate limit check
	now := time.Now()
	if !force && now.Sub(p.lastUpdateTime) < p.updateInterval {
		return // Not enough time has passed since last update
	}
	p.lastUpdateTime = now // Update last update time

	overallProgress := 0.0
	totalBytes := p.totalBytes.Load()
	bytesDownloaded := p.bytesDownloaded.Load()
	if totalBytes > 0 {
		overallProgress = float64(bytesDownloaded) / float64(totalBytes) * 100
	}

	// Calculate speed
	currentBytesDownloadedInterval := p.bytesDownloadedLastInterval.Swap(0) // Get and reset
	lastCalcTime := time.Unix(0, p.lastSpeedCalcTime.Swap(now.UnixNano()))  // Get and reset

	duration := now.Sub(lastCalcTime).Seconds()
	speed := 0.0
	if duration > 0 {
		speed = float64(currentBytesDownloadedInterval) / duration
	}

	// Clear current line and print new progress.
	fmt.Fprintf(p.progressOutput, "\r\033[K * Overall: %d/%d files (%s/%s, %.1f%%) Speed: %s/s  ",
		p.filesDownloaded.Load(), p.totalFiles.Load(),
		formatBytes(bytesDownloaded), formatBytes(totalBytes), overallProgress,
		formatBytes(int64(speed)))
	if ended {
		totalBytes := p.totalBytes.Load()
		bytesDownloaded := p.bytesDownloaded.Load()

		if bytesDownloaded == totalBytes {
			fmt.Fprintf(p.progressOutput, "\n * Download complete. Total files: %d, Total bytes: %s.\n",
				p.filesDownloaded.Load(), formatBytes(bytesDownloaded))
		} else if bytesDownloaded > totalBytes {
			fmt.Fprintf(p.progressOutput, "\n * Download exceeds the expected total. Total files: %d, Total bytes: %s.\n",
				p.filesDownloaded.Load(), formatBytes(bytesDownloaded))
		} else {
			// If downloaded bytes are less than expected total
			fmt.Fprintf(p.progressOutput, "\n * Download incomplete. Downloaded %s of %s. Files processed: %d of %d.\n",
				formatBytes(bytesDownloaded), formatBytes(totalBytes),
				p.filesDownloaded.Load(), p.totalFiles.Load())
		}
	}
}

// ClearProgressLine clears the last printed progress line.
func (p *DownloadProgress) ClearProgressLine() {
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprint(p.progressOutput, "\r\033[K")
}

// ProgressWriter wraps an io.Writer to report progress.
type ProgressWriter struct {
	Writer   io.Writer
	Progress *DownloadProgress
}

// Write implements the io.Writer interface.
func (pw *ProgressWriter) Write(p []byte) (int, error) {
	n, err := pw.Writer.Write(p)
	if err == nil {
		pw.Progress.AddBytesCopied(int64(n))
		pw.Progress.PrintProgress(false, false) // Update progress, not forcing
	}
	return n, err
}

// NewClient creates a new Client instance.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("server URL cannot be empty")
	}
	if cfg.LocalDir == "" {
		return nil, fmt.Errorf("local directory cannot be empty")
	}

	absLocalDir, err := filepath.Abs(cfg.LocalDir)
	if err != nil {
		return nil, fmt.Errorf("invalid local directory path: %w", err)
	}
	cfg.LocalDir = absLocalDir

	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}

	// Determine effective log level
	if cfg.Verbose { // If Verbose is true, force LogLevelVerbose
		cfg.LogLevel = LogLevelVerbose
	}

	var infoWriter io.Writer = io.Discard
	var errorWriter io.Writer = io.Discard

	if cfg.LoggerOutput == nil {
		cfg.LoggerOutput = io.Discard // Default to discard if not set
	}

	switch cfg.LogLevel {
	case LogLevelSilent:
		// Both remain Discard
	case LogLevelError:
		errorWriter = cfg.LoggerOutput
	case LogLevelRepair:
		infoWriter = cfg.LoggerOutput
		errorWriter = cfg.LoggerOutput
	case LogLevelInfo:
		infoWriter = cfg.LoggerOutput
		errorWriter = cfg.LoggerOutput
	case LogLevelVerbose:
		infoWriter = cfg.LoggerOutput
		errorWriter = cfg.LoggerOutput
	}

	infoLogger := misc.NewLog(infoWriter, "[HTTPCLI] ", log.LstdFlags|log.Lmsgprefix)
	errorLogger := misc.NewLog(errorWriter, "[HTTP_ERROR] ", log.LstdFlags|log.Lmsgprefix|log.Lshortfile) // Add Lshortfile for error origin

	if cfg.ProgressOutput == nil {
		cfg.ProgressOutput = io.Discard
	}
	if cfg.ProgressUpdateInterval <= 0 {
		cfg.ProgressUpdateInterval = time.Second
	}
	progressTracker := NewDownloadProgress(cfg.ProgressOutput, cfg.ProgressUpdateInterval)

	return &Client{
		config:               cfg,
		infoLogger:           infoLogger,
		errorLogger:          errorLogger,
		queue:                make(chan FileInfo, cfg.Concurrency*2),
		absLocalDownloadRoot: absLocalDir,
		progressTracker:      progressTracker,
	}, nil
}

// logInfo logs informational messages if the log level permits.
func (c *Client) logInfo(format string, v ...interface{}) {
	if c.config.LogLevel >= LogLevelInfo {
		c.infoLogger.Printf(format, v...)
	}
}

// logRepair logs repair and re-download decisions if the log level permits.
func (c *Client) logRepair(format string, v ...interface{}) {
	if c.config.LogLevel >= LogLevelRepair {
		c.infoLogger.Printf(format, v...)
	}
}

// logError logs error messages if the log level permits.
func (c *Client) logError(format string, v ...interface{}) {
	if c.config.LogLevel >= LogLevelError {
		c.errorLogger.Printf(format, v...)
	}
}

// logVerbose logs verbose messages if the log level permits.
func (c *Client) logVerbose(format string, v ...interface{}) {
	if c.config.LogLevel >= LogLevelVerbose {
		c.infoLogger.Printf(format, v...)
	}
}

// Start initiates the download process.
func (c *Client) Start(ctx context.Context) error {
	c.logInfo("Starting client download from %s to %s", c.config.ServerURL, c.config.LocalDir)

	if !c.config.DryRun {
		if err := os.MkdirAll(c.config.LocalDir, 0755); err != nil {
			c.logError("Failed to create local directory %s: %v", c.config.LocalDir, err)
			return fmt.Errorf("failed to create local directory %s: %w", c.config.LocalDir, err)
		}
	} else {
		c.logInfo("Dry run enabled: no files will be downloaded or created.")
	}

	// Probe only the selected destination, not a process-wide OS capability.
	c.linkCreationAvailable = c.config.DryRun || probeSymlinkCreation(c.absLocalDownloadRoot)
	// Fetch all file information first
	filesToDownload, err := c.fetchFileList(ctx)
	if err != nil {
		c.logError("Failed to fetch file list: %v", err)
		return fmt.Errorf("failed to fetch file list: %w", err)
	}

	// Prepare real directories first; files keep listing order and links are last.
	dirs := orderedReceiveDirectories(filesToDownload, c.receiveActions)
	prepared := dirs[:0]
	for _, dir := range dirs {
		if err := c.downloadFile(ctx, http.DefaultClient, filesToDownload[dir.index]); err != nil {
			c.logError("Failed to prepare directory %s: %v", filesToDownload[dir.index].Path, err)
			continue
		}
		prepared = append(prepared, dir)
		c.progressTracker.FileCompleted()
	}
	// Initialize queue size based on number of files determined
	c.queue = make(chan FileInfo, c.config.Concurrency*2)

	for i := 0; i < c.config.Concurrency; i++ {
		c.wg.Add(1)
		go c.worker(ctx)
	}

	// Now populate the queue with files to download
	for _, fileInfo := range filesToDownload {
		if c.receiveActions[fileInfo.Path] != ReceiveContent {
			continue
		}
		select {
		case c.queue <- fileInfo: // Try to send fileInfo
			// Successfully sent
		case <-ctx.Done(): // Context cancelled
			c.logInfo("Client stopped populating queue due to context cancellation: %v", ctx.Err())
			close(c.queue)   // Close queue to unblock workers
			c.wg.Wait()      // Wait for workers to finish current tasks
			return ctx.Err() // Return context cancellation error
		}
	}

	close(c.queue)
	c.wg.Wait()
	for _, file := range filesToDownload {
		if c.receiveActions[file.Path] != ReceiveLink {
			continue
		}
		if err := c.downloadFile(ctx, http.DefaultClient, file); err != nil {
			c.logError("Failed to receive link %s: %v", file.Path, err)
		} else {
			c.progressTracker.FileCompleted()
		}
	}

	if !c.config.DryRun && ctx.Err() == nil {
		for i := len(prepared) - 1; i >= 0; i-- {
			file := filesToDownload[prepared[i].index]
			if file.Mode == nil || file.Path == "/" {
				continue
			}
			full := filepath.Join(c.absLocalDownloadRoot, filepath.FromSlash(file.Path))
			if err := ApplyPermissions(c.absLocalDownloadRoot, full, file.Mode, true); err != nil {
				c.logError("Failed to set directory permissions for %s: %v", file.Path, err)
			}
		}
	}
	c.progressTracker.PrintProgress(true, true)
	//c.progressTracker.ClearProgressLine() // Clear final progress line
	c.logInfo("Download process completed.")
	return ctx.Err()
}

func (c *Client) setAcceptEncodingForCompress(req *http.Request) {
	// Set Accept-Encoding to declare support for zstd, gzip
	if c.config.NoCompress {
		req.Header.Set("Accept-Encoding", "identity") // No compression
	} else {
		req.Header.Set("Accept-Encoding", "zstd, gzip") // Support zstd and gzip
	}
}

var errUnsupportedContentEncoding = errors.New("unsupported content encoding")

func (c *Client) decodedResponseReader(resp *http.Response, label string, allowUnknown bool) (io.Reader, func(), error) {
	contentEncoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	switch contentEncoding {
	case "zstd":
		c.logVerbose("Decompressing %s with Zstandard (zstd)", label)
		zstdReader, err := zstd.NewReader(resp.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating zstd reader for %s: %w", label, err)
		}
		return zstdReader, zstdReader.Close, nil
	case "gzip":
		c.logVerbose("Decompressing %s with Gzip", label)
		gzipReader, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("error creating gzip reader for %s: %w", label, err)
		}
		return gzipReader, func() { _ = gzipReader.Close() }, nil
	case "", "identity":
		c.logVerbose("No content encoding for %s", label)
		return resp.Body, func() {}, nil
	default:
		if allowUnknown {
			c.logInfo("Warning: Unknown Content-Encoding '%s' for %s. Attempting direct read.", contentEncoding, label)
			return resp.Body, func() {}, nil
		}
		return nil, nil, fmt.Errorf("%w %q for %s", errUnsupportedContentEncoding, contentEncoding, label)
	}
}

// worker goroutine to download files from the queue.
func (c *Client) worker(ctx context.Context) {
	defer c.wg.Done()
	httpClient := &http.Client{}

	for fileInfo := range c.queue {
		select {
		case <-ctx.Done(): // Context cancelled, exit worker
			c.logInfo("worker exiting due to context cancellation: %v", ctx.Err())
			return // Exit the worker goroutine
		default:
			// Continue with download
		}
		err := c.downloadFile(ctx, httpClient, fileInfo)
		if err != nil {
			c.logError("Failed to download file %s: %v", fileInfo.Path, err)
			time.Sleep(250 * time.Millisecond) // Small delay before trying next file
			continue                           // Skip to next file in queue
		}
		c.progressTracker.FileCompleted()
		c.progressTracker.PrintProgress(false, false) // Force a final progress update for overall count
	}
}

func encodePathSegmentPreservingSlashes(pathStr string) string {
	if pathStr == "" {
		return ""
	}
	// Split the path into segments
	parts := strings.Split(pathStr, "/")
	var encodedParts []string
	for _, part := range parts {
		// Encode each segment. url.PathEscape is safe for individual segments.
		encodedParts = append(encodedParts, url.PathEscape(part))
	}
	// Rejoin with slashes
	return strings.Join(encodedParts, "/")
}

// downloadFile downloads a single file, supporting resume with Range header and decompression.
func (c *Client) downloadFile(ctx context.Context, httpClient *http.Client, fileInfo FileInfo) error {
	select {
	case <-ctx.Done():
		return ctx.Err() // Return context cancellation error immediately
	default:
	}

	proposedLocalPath := ""
	if fileInfo.Path == "/" && !fileInfo.IsDir {
		// Special case: server only serves a root file, other than directory
		if fileInfo.Name == "" {
			return fmt.Errorf("invalid file info: root path with empty name and not a directory")
		}
		proposedLocalPath = filepath.Join(c.config.LocalDir, filepath.FromSlash(fileInfo.Name))
	} else {
		proposedLocalPath = filepath.Join(c.config.LocalDir, filepath.FromSlash(fileInfo.Path))
	}
	cleanedLocalPath := filepath.Clean(proposedLocalPath)

	relLocalPath, err := filepath.Rel(c.absLocalDownloadRoot, cleanedLocalPath)
	if err != nil || relLocalPath == ".." ||
		strings.HasPrefix(relLocalPath, ".."+string(filepath.Separator)) || filepath.IsAbs(relLocalPath) {
		return fmt.Errorf("SECURITY ALERT: Attempted path traversal detected for server path '%s'. Resolved local path '%s' is outside root '%s'",
			fileInfo.Path, cleanedLocalPath, c.absLocalDownloadRoot)
	}
	localFilePath := cleanedLocalPath
	if err := c.checkReceiveParents(localFilePath); err != nil {
		return err
	}
	if c.receiveActions[fileInfo.Path] == ReceiveLink {
		return c.receiveLink(ctx, httpClient, fileInfo, localFilePath)
	}
	if info, err := os.Lstat(localFilePath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			if fileInfo.IsDir {
				if !c.config.Overwrite && !c.config.Resume {
					return fmt.Errorf("local symlink conflicts with directory at %s", fileInfo.Path)
				}
				if !c.config.DryRun {
					if err := os.Remove(localFilePath); err != nil {
						return err
					}
				}
			} else {
				return c.receiveContentOverLink(ctx, httpClient, fileInfo, localFilePath)
			}
		}
		if info.Mode()&os.ModeSymlink == 0 && (info.IsDir() != fileInfo.IsDir || (!info.IsDir() && !info.Mode().IsRegular())) {
			return fmt.Errorf("local type conflicts at %s", fileInfo.Path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	var downloadURL string
	var localFileExists bool
	var localFileSize int64
	var localModTime time.Time
	var localMode os.FileMode

	if stat, err := os.Stat(localFilePath); err == nil {
		localFileExists = true
		localFileSize = stat.Size()
		localMode = stat.Mode()
		localModTime = stat.ModTime()
		c.logVerbose("Local file exists: %s, size: %d bytes", localFilePath, localFileSize)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("error checking local file %s: %w", localFilePath, err)
	}

	if fileInfo.IsDir {
		if !c.config.DryRun {
			if err := os.MkdirAll(localFilePath, 0755); err != nil {
				return fmt.Errorf("error creating directory for %s: %w", localFilePath, err)
			}
		}
		return nil
	} else {
		remoteURL, err := url.Parse(c.config.ServerURL)
		if err != nil {
			c.logError("Error parsing server URL for %s: %v", fileInfo.Path, err)
			return err
		}

		standardizedPath := filepath.ToSlash(fileInfo.Path)

		// Escape each URL path segment while preserving slashes, so special
		// characters such as # stay inside the path instead of becoming fragments.
		encodedFileInfoURLPath := encodePathSegmentPreservingSlashes(standardizedPath)

		parsedFileInfoURLPath, err := url.Parse(encodedFileInfoURLPath)
		if err != nil {
			return fmt.Errorf("error parsing fileInfo.Path '%s' as URL: %w", fileInfo.Path, err)
		}

		downloadURL = remoteURL.ResolveReference(parsedFileInfoURLPath).String()

		if localFileExists && localFileSize == fileInfo.Size && localModTime.Equal(fileInfo.ModTime) && (c.config.Resume || PermissionsDiffer(fileInfo.Mode, localMode)) {
			c.logVerbose("File %s already matches server size and modification time. Skipping download.", localFilePath)
			c.progressTracker.AddBytesDownloaded(fileInfo.Size)
			if c.config.DryRun {
				return nil
			}
			return ApplyPermissions(c.absLocalDownloadRoot, localFilePath, fileInfo.Mode, false)
		}

		if c.config.Resume && localFileExists {
			if c.config.DryRun {
				c.logInfo("Dry run: Would repair or re-download %s to %s", downloadURL, localFilePath)
				return nil
			}
			repaired, err := c.repairFileWithBlake3(ctx, httpClient, downloadURL, localFilePath, fileInfo, localFileSize)
			if err != nil {
				return err
			}
			if repaired {
				return ApplyPermissions(c.absLocalDownloadRoot, localFilePath, fileInfo.Mode, false)
			}
			c.logRepair("BLAKE3 repair unavailable or inefficient for %q; re-downloading full file", localFilePath)
			if err := c.downloadFullFile(ctx, httpClient, downloadURL, localFilePath, fileInfo); err != nil {
				return err
			}
			c.logRepair("Full download completed for %q: downloaded %s", localFilePath, formatBytes(fileInfo.Size))
			return nil
		}

		if localFileExists && !c.config.Overwrite {
			c.logInfo("Skipping existing file (use -o to overwrite): %s", localFilePath)
			c.progressTracker.AddBytesDownloaded(localFileSize)
			return nil
		} else if localFileExists && c.config.Overwrite && !c.config.DryRun {
			c.logInfo("Overwriting existing file: %s", localFilePath)
		} else if c.config.DryRun {
			c.logInfo("Dry run: Would download %s to %s", downloadURL, localFilePath)
			return nil
		}
	}

	return c.downloadFullFile(ctx, httpClient, downloadURL, localFilePath, fileInfo)
}

func (c *Client) downloadFullFile(ctx context.Context, httpClient *http.Client, downloadURL, localFilePath string, fileInfo FileInfo) error {
	req, err := http.NewRequestWithContext(ctx, "GET", downloadURL, nil)
	if err != nil {
		return fmt.Errorf("error creating download request for %s: %w", downloadURL, err)
	}

	c.setAcceptEncodingForCompress(req)

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		c.logError("Error downloading %s: %v", downloadURL, err)
		return fmt.Errorf("error downloading %s: %w", downloadURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned unexpected status %s for %s", resp.Status, downloadURL)
	}

	if err := os.MkdirAll(filepath.Dir(localFilePath), 0755); err != nil {
		return fmt.Errorf("error creating parent directories for %s: %w", localFilePath, err)
	}

	outFile, err := os.OpenFile(localFilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("error opening/creating local file %s with mode %s: %v", localFilePath, getFileModeString(os.O_CREATE|os.O_WRONLY|os.O_TRUNC), err)
	}
	defer outFile.Close()

	bodyReader, closeReader, err := c.decodedResponseReader(resp, fileInfo.Path, true)
	if err != nil {
		return err
	}
	defer closeReader()

	writerForCopy := io.Writer(outFile)
	if !c.config.Verbose { // ProgressWriter is only active if Verbose is false
		writerForCopy = &ProgressWriter{
			Writer:   outFile,
			Progress: c.progressTracker,
		}
	}

	bytesCopiedSuccessfully, err := io.Copy(writerForCopy, bodyReader)

	if err != nil && err != io.EOF {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		c.logError("Error during file copy for %s: %v", localFilePath, err)
		return fmt.Errorf("error during file copy for %s: %w", localFilePath, err)
	}

	if bytesCopiedSuccessfully != fileInfo.Size {
		c.logError("CRITICAL WARNING: Final size of %s (%d bytes) does not match expected server size (%d bytes)! File is incomplete or corrupted",
			localFilePath, bytesCopiedSuccessfully, fileInfo.Size)
		return fmt.Errorf("CRITICAL WARNING: Final size of %s (%d bytes) does not match expected server size (%d bytes)! File is incomplete or corrupted",
			localFilePath, bytesCopiedSuccessfully, fileInfo.Size)
	}
	c.logVerbose("Downloaded %s (%d bytes) to %s. Total size on disk: %d bytes (expected full: %d)",
		filepath.Base(localFilePath), bytesCopiedSuccessfully, localFilePath, bytesCopiedSuccessfully, fileInfo.Size)

	if err := os.Chtimes(localFilePath, time.Now(), fileInfo.ModTime); err != nil {
		c.logInfo("Warning: Could not set modification time for %s: %v", localFilePath, err)
	}

	return ApplyPermissions(c.absLocalDownloadRoot, localFilePath, fileInfo.Mode, false)
}

type blake3Manifest struct {
	Path         string
	Size         int64
	ModTime      time.Time
	BlockSize    int64
	ManifestSize int64
	LimitSize    int64
	Blocks       []blake3ManifestBlockRecord
}

var errBlake3ManifestUnsupported = errors.New("BLAKE3 manifest unsupported")

func (c *Client) repairFileWithBlake3(ctx context.Context, httpClient *http.Client, downloadURL, localFilePath string, fileInfo FileInfo, localFileSize int64) (bool, error) {
	manifestLimitSize := int64(0)
	if localFileSize < fileInfo.Size {
		manifestLimitSize = localFileSize
	}
	if fileInfo.Size >= 128<<20 {
		c.logRepair("Waiting for remote BLAKE3 manifest for %q", fileInfo.Path)
	}
	manifest, err := c.fetchBlake3Manifest(ctx, httpClient, downloadURL, manifestLimitSize)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if errors.Is(err, errManifestRead) {
			c.logRepair("Remote read failed while checking %q; falling back to full download", localFilePath)
			return false, nil
		}
		if errors.Is(err, errBlake3ManifestUnsupported) {
			c.logRepair("Repair check unavailable for %q: server does not provide BLAKE3 manifest; falling back to full download", localFilePath)
			return false, nil
		}
		return false, err
	}
	if manifest.Size != fileInfo.Size || !manifest.ModTime.Equal(fileInfo.ModTime) {
		c.logVerbose("Using fresh manifest metadata for %q: size=%d, mod_time=%s", fileInfo.Path, manifest.Size, manifest.ModTime.Format(time.RFC3339Nano))
		fileInfo.Size = manifest.Size
		fileInfo.ModTime = manifest.ModTime
	}

	plan, err := c.planBlake3Repair(ctx, localFilePath, localFileSize, manifest)
	if err != nil {
		return false, err
	}
	summary := repairSummary{
		localSize:       localFileSize,
		remoteSize:      manifest.Size,
		kind:            plan.Kind,
		rangeCount:      len(plan.Ranges),
		transferSize:    plan.TransferBytes,
		dirtyRangeCount: plan.DirtyRangeCount,
		dirtySize:       plan.DirtyBytes,
		truncateSize:    positiveDelta(localFileSize, manifest.Size),
	}
	if plan.Kind == repairPlanSparseRepair && shouldRedownloadInsteadOfRepair(manifest.Size, plan.DirtyBytes, plan.DirtyRangeCount) {
		c.logRepairPlan(localFilePath, summary, "full-download")
		return false, nil
	}

	c.logRepairPlan(localFilePath, summary, "repair")

	if len(plan.Ranges) == 0 {
		if err := os.Truncate(localFilePath, manifest.Size); err != nil {
			return false, fmt.Errorf("error truncating %s to %d bytes: %w", localFilePath, manifest.Size, err)
		}
		if err := os.Chtimes(localFilePath, time.Now(), manifest.ModTime); err != nil {
			c.logInfo("Warning: Could not set modification time for %s: %v", localFilePath, err)
		}
		if manifest.Size > 0 {
			c.progressTracker.AddBytesDownloaded(manifest.Size)
		}
		c.logRepair("Repair completed for %q: no range download, final size %s", localFilePath, formatBytes(manifest.Size))
		return true, nil
	}

	if err := os.MkdirAll(filepath.Dir(localFilePath), 0755); err != nil {
		return false, fmt.Errorf("error creating parent directories for %s: %w", localFilePath, err)
	}
	outFile, err := os.OpenFile(localFilePath, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return false, fmt.Errorf("error opening local file %s for repair: %w", localFilePath, err)
	}
	defer outFile.Close()

	retainedBytes := manifest.Size - plan.TransferBytes
	if retainedBytes > 0 {
		c.progressTracker.AddBytesDownloaded(retainedBytes)
		c.progressTracker.PrintProgress(true, false)
	}

	for _, repairRange := range plan.Ranges {
		if err := c.downloadRange(ctx, httpClient, downloadURL, outFile, repairRange); err != nil {
			if errors.Is(err, errRangeRepairUnsupported) {
				if retainedBytes > 0 {
					c.progressTracker.AddBytesDownloaded(-retainedBytes)
				}
				return false, nil
			}
			return false, err
		}
	}

	if err := outFile.Truncate(manifest.Size); err != nil {
		return false, fmt.Errorf("error truncating %s to %d bytes after repair: %w", localFilePath, manifest.Size, err)
	}
	if err := os.Chtimes(localFilePath, time.Now(), manifest.ModTime); err != nil {
		c.logInfo("Warning: Could not set modification time for %s: %v", localFilePath, err)
	}
	c.logRepair("Repair completed for %q: %d range request(s), downloaded %s, final size %s", localFilePath, len(plan.Ranges), formatBytes(plan.TransferBytes), formatBytes(manifest.Size))
	return true, nil
}

type repairPlanKind string

const (
	repairPlanTailResume   repairPlanKind = "tail-resume"
	repairPlanTruncateOnly repairPlanKind = "truncate-only"
	repairPlanSparseRepair repairPlanKind = "sparse-repair"
)

type blake3RepairPlan struct {
	Kind            repairPlanKind
	Ranges          []repairRange
	TransferBytes   int64
	DirtyBytes      int64
	DirtyRangeCount int
}

type repairSummary struct {
	localSize       int64
	remoteSize      int64
	kind            repairPlanKind
	rangeCount      int
	transferSize    int64
	dirtyRangeCount int
	dirtySize       int64
	truncateSize    int64
}

func (c *Client) logRepairPlan(localFilePath string, summary repairSummary, action string) {
	retainedSize := summary.remoteSize - summary.transferSize
	if retainedSize < 0 {
		retainedSize = 0
	}

	switch action {
	case "full-download":
		reason := "dirty bytes exceed 50% of remote size"
		if summary.dirtyRangeCount > maxRepairRangeCount {
			reason = fmt.Sprintf("dirty ranges exceed %d", maxRepairRangeCount)
		}
		c.logRepair("Repair check for %q: kind=%s local=%s remote=%s, %d dirty range(s) totaling %s, download %s in %d range request(s); full download selected (%s)",
			localFilePath, summary.kind, formatBytes(summary.localSize), formatBytes(summary.remoteSize), summary.dirtyRangeCount, formatBytes(summary.dirtySize), formatBytes(summary.transferSize), summary.rangeCount, reason)
	default:
		c.logRepair("Repair plan for %q: kind=%s local=%s remote=%s, keep %s, download %s in %d range request(s), dirty %s in %d range(s), truncate %s",
			localFilePath, summary.kind, formatBytes(summary.localSize), formatBytes(summary.remoteSize), formatBytes(retainedSize), formatBytes(summary.transferSize), summary.rangeCount, formatBytes(summary.dirtySize), summary.dirtyRangeCount, formatBytes(summary.truncateSize))
	}
}

func positiveDelta(a, b int64) int64 {
	if a > b {
		return a - b
	}
	return 0
}

func (c *Client) fetchBlake3Manifest(ctx context.Context, httpClient *http.Client, downloadURL string, limitSize int64) (*blake3Manifest, error) {
	manifestURL, err := url.Parse(downloadURL)
	if err != nil {
		return nil, err
	}
	q := manifestURL.Query()
	q.Set("manifest", blake3ManifestAlgo)
	q.Set("block_size", fmt.Sprintf("%d", defaultManifestBlockSize))
	if limitSize > 0 {
		q.Set("limit_size", fmt.Sprintf("%d", limitSize))
	}
	manifestURL.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	c.setAcceptEncodingForCompress(req)

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, fmt.Errorf("error fetching BLAKE3 manifest for %s: %w", downloadURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, errBlake3ManifestUnsupported
	}

	reader, closeReader, err := c.decodedResponseReader(resp, "BLAKE3 manifest", false)
	if err != nil {
		if errors.Is(err, errUnsupportedContentEncoding) {
			return nil, errBlake3ManifestUnsupported
		}
		return nil, err
	}
	defer closeReader()

	scanner := bufio.NewScanner(reader)
	var manifest blake3Manifest
	lastReport := time.Now()
	seenHeader := false
	for scanner.Scan() {
		line := scanner.Bytes()
		var typed struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &typed); err != nil {
			return nil, errBlake3ManifestUnsupported
		}
		switch typed.Type {
		case "file":
			if seenHeader {
				return nil, errBlake3ManifestUnsupported
			}
			seenHeader = true
			var header blake3ManifestFileRecord
			if err := json.Unmarshal(line, &header); err != nil {
				return nil, err
			}
			if header.Algo != blake3ManifestAlgo {
				return nil, errBlake3ManifestUnsupported
			}
			if header.Size < 0 || header.ManifestSize < 0 || header.ManifestSize > header.Size || header.BlockSize <= 0 {
				return nil, fmt.Errorf("invalid BLAKE3 manifest dimensions")
			}
			modTime, err := time.Parse(time.RFC3339Nano, header.ModTime)
			if err != nil {
				return nil, err
			}
			manifest.Path = header.Path
			manifest.Size = header.Size
			manifest.ModTime = modTime
			manifest.BlockSize = normalizeManifestBlockSize(header.BlockSize)
			manifest.ManifestSize = header.ManifestSize
			manifest.LimitSize = header.LimitSize
		case manifestReadErrorRecord:
			return nil, errManifestRead
		case "block":
			if !seenHeader {
				return nil, errBlake3ManifestUnsupported
			}
			var block blake3ManifestBlockRecord
			if err := json.Unmarshal(line, &block); err != nil {
				return nil, err
			}
			manifest.Blocks = append(manifest.Blocks, block)
			if time.Since(lastReport) >= 2*time.Second {
				total := manifest.ManifestSize
				if total == 0 {
					total = manifest.Size
				}
				c.logRepair("Remote verification for %q: %s / %s", manifest.Path, formatBytes(block.Offset+block.Size), formatBytes(total))
				lastReport = time.Now()
			}
		default:
			return nil, errBlake3ManifestUnsupported
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !seenHeader {
		return nil, errBlake3ManifestUnsupported
	}
	if manifest.BlockSize <= 0 {
		return nil, errBlake3ManifestUnsupported
	}
	if manifest.ManifestSize == 0 {
		manifest.ManifestSize = manifest.Size
	}
	if manifest.ManifestSize < manifest.Size && (limitSize <= 0 || manifest.ManifestSize < limitSize || manifest.ManifestSize%manifest.BlockSize != 0) {
		return nil, errBlake3ManifestUnsupported
	}
	count := manifest.ManifestSize / manifest.BlockSize
	if manifest.ManifestSize%manifest.BlockSize != 0 {
		count++
	}
	if int64(len(manifest.Blocks)) != count {
		return nil, fmt.Errorf("incomplete BLAKE3 manifest")
	}
	for i, block := range manifest.Blocks {
		offset, size := manifestBlockBounds(i, manifest.ManifestSize, manifest.BlockSize)
		hash, err := hex.DecodeString(block.Hash)
		if block.Index != i || block.Offset != offset || block.Size != size || err != nil || len(hash) != 32 {
			return nil, fmt.Errorf("invalid BLAKE3 block %d", i)
		}
	}
	return &manifest, nil
}

type repairRange struct {
	Offset int64
	Size   int64
}

func (r repairRange) endInclusive() int64 {
	return r.Offset + r.Size - 1
}

func (c *Client) planBlake3Repair(ctx context.Context, localFilePath string, localFileSize int64, manifest *blake3Manifest) (blake3RepairPlan, error) {
	// Only complete local blocks can be reused. The missing suffix is
	// downloaded unconditionally, so its hashes cannot change the plan.
	compareSize := manifest.Size
	if localFileSize < manifest.Size {
		compareSize = localFileSize / manifest.BlockSize * manifest.BlockSize
	}
	localFile, err := os.Open(localFilePath)
	if err != nil {
		return blake3RepairPlan{}, err
	}
	defer localFile.Close()

	if compareSize >= 128<<20 {
		c.logRepair("Checking local blocks for %q (%s)", localFilePath, formatBytes(compareSize))
	}
	lastReport := time.Now()
	var dirtyRanges []repairRange
	err = streamManifestBlocks(ctx, localFile, compareSize, manifest.BlockSize, func(batch []blake3ManifestBlockRecord) error {
		for _, block := range batch {
			if block.Hash != manifest.Blocks[block.Index].Hash {
				dirtyRanges = append(dirtyRanges, repairRange{Offset: block.Offset, Size: block.Size})
			}
		}
		if time.Since(lastReport) >= 2*time.Second {
			last := batch[len(batch)-1]
			c.logRepair("Local verification for %q: %s / %s", localFilePath, formatBytes(last.Offset+last.Size), formatBytes(compareSize))
			lastReport = time.Now()
		}
		return ctx.Err()
	})
	if err != nil {
		return blake3RepairPlan{}, err
	}
	dirtyRanges = mergeRepairRanges(dirtyRanges)
	// Merging the tail may extend the final dirty range in place.
	dirtyBytes := repairRangesSize(dirtyRanges)
	ranges := dirtyRanges
	if compareSize < manifest.Size {
		ranges = append(ranges, repairRange{Offset: compareSize, Size: manifest.Size - compareSize})
	}
	ranges = mergeRepairRanges(ranges)

	if localFileSize < manifest.Size && len(dirtyRanges) == 0 {
		return blake3RepairPlan{
			Kind:          repairPlanTailResume,
			Ranges:        ranges,
			TransferBytes: manifest.Size - compareSize,
		}, nil
	}

	kind := repairPlanSparseRepair
	if localFileSize > manifest.Size && len(ranges) == 0 {
		kind = repairPlanTruncateOnly
	}

	return blake3RepairPlan{
		Kind:            kind,
		Ranges:          ranges,
		TransferBytes:   repairRangesSize(ranges),
		DirtyBytes:      dirtyBytes,
		DirtyRangeCount: len(dirtyRanges),
	}, nil
}

func repairRangesSize(ranges []repairRange) int64 {
	var total int64
	for _, repairRange := range ranges {
		total += repairRange.Size
	}
	return total
}

func mergeRepairRanges(ranges []repairRange) []repairRange {
	if len(ranges) < 2 {
		return ranges
	}
	merged := ranges[:0]
	for _, current := range ranges {
		if len(merged) == 0 {
			merged = append(merged, current)
			continue
		}
		last := &merged[len(merged)-1]
		if last.Offset+last.Size == current.Offset {
			last.Size += current.Size
			continue
		}
		merged = append(merged, current)
	}
	return merged
}

const maxRepairRangeCount = 128

func shouldRedownloadInsteadOfRepair(remoteSize, transferBytes int64, rangeCount int) bool {
	if remoteSize == 0 {
		return false
	}
	if rangeCount > maxRepairRangeCount {
		return true
	}
	return transferBytes > remoteSize/2
}

var errRangeRepairUnsupported = errors.New("range repair unsupported")

func (c *Client) downloadRange(ctx context.Context, httpClient *http.Client, downloadURL string, outFile *os.File, repairRange repairRange) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", repairRange.Offset, repairRange.endInclusive()))
	c.setAcceptEncodingForCompress(req)

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("error downloading range %d-%d from %s: %w", repairRange.Offset, repairRange.endInclusive(), downloadURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusPartialContent {
		return errRangeRepairUnsupported
	}

	bodyReader, closeReader, err := c.decodedResponseReader(resp, fmt.Sprintf("range %d-%d", repairRange.Offset, repairRange.endInclusive()), false)
	if err != nil {
		return errRangeRepairUnsupported
	}
	defer closeReader()

	writer := io.Writer(&writeAtWriter{file: outFile, offset: repairRange.Offset})
	if !c.config.Verbose {
		writer = &ProgressWriter{
			Writer:   writer,
			Progress: c.progressTracker,
		}
	}
	written, err := io.Copy(writer, bodyReader)
	if err != nil {
		return err
	}
	if written != repairRange.Size {
		return fmt.Errorf("range repair wrote %d bytes for range %d-%d, want %d", written, repairRange.Offset, repairRange.endInclusive(), repairRange.Size)
	}
	return nil
}

type writeAtWriter struct {
	file   *os.File
	offset int64
}

func (w *writeAtWriter) Write(p []byte) (int, error) {
	n, err := w.file.WriteAt(p, w.offset)
	w.offset += int64(n)
	return n, err
}

// Helper for logging file mode strings
func getFileModeString(mode int) string {
	var parts []string
	if mode&os.O_RDONLY != 0 {
		parts = append(parts, "O_RDONLY")
	}
	if mode&os.O_WRONLY != 0 {
		parts = append(parts, "O_WRONLY")
	}
	if mode&os.O_RDWR != 0 {
		parts = append(parts, "O_RDWR")
	}
	if mode&os.O_APPEND != 0 {
		parts = append(parts, "O_APPEND")
	}
	if mode&os.O_CREATE != 0 {
		parts = append(parts, "O_CREATE")
	}
	if mode&os.O_EXCL != 0 {
		parts = append(parts, "O_EXCL")
	}
	if mode&os.O_SYNC != 0 {
		parts = append(parts, "O_SYNC")
	}
	if mode&os.O_TRUNC != 0 {
		parts = append(parts, "O_TRUNC")
	}
	return strings.Join(parts, "|")
}

// shouldExclude checks if a path matches any exclude patterns.
func (c *Client) shouldExclude(filePath string) bool {
	for _, pattern := range c.config.Exclude {
		cleanFilePath := path.Clean(filePath)

		matched, err := filepath.Match(pattern, filepath.Base(cleanFilePath))
		if err != nil {
			c.logError("Error with exclude pattern %s (base name): %v", pattern, err)
			continue
		}
		if matched {
			return true
		}
		matched, err = filepath.Match(pattern, cleanFilePath)
		if err != nil {
			c.logError("Error with exclude pattern %s (full path): %v", pattern, err)
			continue
		}
		if matched {
			return true
		}
	}
	return false
}

// shouldInclude checks if a path matches any include patterns.
func (c *Client) shouldInclude(filePath string) bool {
	if len(c.config.Include) == 0 {
		return true
	}
	for _, pattern := range c.config.Include {
		cleanFilePath := path.Clean(filePath)

		matched, err := filepath.Match(pattern, filepath.Base(cleanFilePath))
		if err != nil {
			c.logError("Error with include pattern %s (base name): %v", pattern, err)
			continue
		}
		if matched {
			return true
		}
		matched, err = filepath.Match(pattern, cleanFilePath)
		if err != nil {
			c.logError("Error with include pattern %s (full path): %v", pattern, err)
			continue
		}
		if matched {
			return true
		}
	}
	return false
}
