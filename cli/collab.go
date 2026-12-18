package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Chat, tracker, wiki and CI sources, where people paste credentials:
//
//	--slack all|channel[,channel]   messages, thread replies and text files
//	                                 (SLACK_TOKEN: a user or bot token)
//	--jira URL[?project=KEY|?jql=Q]  issue summaries, descriptions,
//	                                 comments and text attachments
//	--confluence URL[?space=KEY]     pages, blog posts, comments and text
//	                                 attachments
//	--jenkins URL                    job configs (config.xml) and console
//	                                 logs of recent builds
//
// Atlassian credentials: JIRA_EMAIL/JIRA_TOKEN, CONFLUENCE_EMAIL/
// CONFLUENCE_TOKEN or ATLASSIAN_EMAIL/ATLASSIAN_TOKEN (an e-mail with an API
// token is basic auth for Atlassian Cloud; a token alone is a Data Center
// personal access token). Jenkins: JENKINS_USER/JENKINS_TOKEN, or none for
// an anonymous instance. Every request is a read (GET).

// Service bases and limits (variables for tests).
var (
	SlackAPI = "https://slack.com/api"
	// MaxSourceItems bounds the messages per channel, issues, pages and
	// jobs listed per source.
	MaxSourceItems = 20000
	// JenkinsBuilds is the number of recent builds whose logs are read per
	// job (--jenkins-builds).
	JenkinsBuilds = 10
)

// textAttachment reports whether an attachment is worth fetching: text
// formats only, within the size limit.
func textAttachment(name, mime string, size, max int64) bool {
	if max > 0 && size > max {
		return false
	}
	m := strings.ToLower(mime)
	if strings.HasPrefix(m, "text/") || strings.Contains(m, "json") || strings.Contains(m, "xml") ||
		strings.Contains(m, "yaml") || strings.Contains(m, "javascript") || strings.Contains(m, "x-sh") {
		return true
	}
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		switch strings.ToLower(name[i:]) {
		case ".txt", ".log", ".env", ".json", ".yml", ".yaml", ".xml", ".conf", ".cfg", ".ini", ".properties", ".sh",
			".ps1", ".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".cs", ".sql", ".tf", ".toml", ".pem", ".key",
			".har", ".csv", ".md", ".config", ".kube", ".zip", ".tar", ".gz", ".tgz", ".docx", ".xlsx", ".pdf":
			return true
		}
	}
	return false
}

// collabGet is getBody with a retry on rate limiting (HTTP 429, Retry-After).
func collabGet(ctx context.Context, c *http.Client, u string, hdr map[string]string) ([]byte, error) {
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", UserAgent)
		req.Header.Set("Accept", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 429 && try < 5 {
			wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			resp.Body.Close()
			if wait <= 0 || wait > 60 {
				wait = 2 << try
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(wait) * time.Second):
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: HTTP %d", redactURL(u), resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	}
}

// lazy returns a Load function that fetches u with hdr when scanned.
func lazy(c *http.Client, u string, hdr map[string]string) func(context.Context) ([]byte, error) {
	return func(ctx context.Context) ([]byte, error) { return collabGet(ctx, c, u, hdr) }
}

// ---- Slack ----

// SlackTargets returns one target per conversation (messages and thread
// replies, one per line) and one per text file shared in it.
func SlackTargets(ctx context.Context, spec string, maxSize int64, timeout time.Duration) ([]Target, error) {
	tok := os.Getenv("SLACK_TOKEN")
	if tok == "" {
		return nil, fmt.Errorf("set SLACK_TOKEN")
	}
	c := &http.Client{Timeout: timeout * 3}
	hdr := map[string]string{"Authorization": "Bearer " + tok}
	call := func(method string, q url.Values, v any) error {
		b, err := collabGet(ctx, c, SlackAPI+"/"+method+"?"+q.Encode(), hdr)
		if err != nil {
			return err
		}
		var st struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		json.Unmarshal(b, &st)
		if !st.OK {
			return fmt.Errorf("slack %s: %s", method, st.Error)
		}
		return json.Unmarshal(b, v)
	}
	type channel struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		User string `json:"user"`
	}
	var all []channel
	cursor := ""
	for {
		q := url.Values{"types": {"public_channel,private_channel,mpim,im"}, "limit": {"200"}, "exclude_archived": {"false"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var res struct {
			Channels []channel `json:"channels"`
			Meta     struct {
				Next string `json:"next_cursor"`
			} `json:"response_metadata"`
		}
		if err := call("conversations.list", q, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Channels...)
		if res.Meta.Next == "" {
			break
		}
		cursor = res.Meta.Next
	}
	want := map[string]bool{}
	if spec != "all" && spec != "" {
		for _, w := range strings.Split(spec, ",") {
			want[strings.TrimPrefix(strings.TrimSpace(w), "#")] = true
		}
	}
	type message struct {
		TS      string `json:"ts"`
		User    string `json:"user"`
		Text    string `json:"text"`
		Replies int    `json:"reply_count"`
		Files   []struct {
			Name     string `json:"name"`
			Mime     string `json:"mimetype"`
			Size     int64  `json:"size"`
			URL      string `json:"url_private_download"`
			Preview  string `json:"preview"`
			Plain    string `json:"plain_text"`
			Title    string `json:"title"`
			Filetype string `json:"filetype"`
		} `json:"files"`
		Attachments []struct {
			Text     string `json:"text"`
			Fallback string `json:"fallback"`
			Pretext  string `json:"pretext"`
		} `json:"attachments"`
	}
	history := func(method string, q url.Values) ([]message, error) {
		var out []message
		cursor := ""
		for len(out) < MaxSourceItems {
			q.Set("limit", "200")
			if cursor != "" {
				q.Set("cursor", cursor)
			}
			var res struct {
				Messages []message `json:"messages"`
				Meta     struct {
					Next string `json:"next_cursor"`
				} `json:"response_metadata"`
			}
			if err := call(method, q, &res); err != nil {
				return out, err
			}
			out = append(out, res.Messages...)
			if res.Meta.Next == "" {
				break
			}
			cursor = res.Meta.Next
		}
		return out, nil
	}
	var out []Target
	var firstErr error
	for _, ch := range all {
		name := ch.Name
		if name == "" {
			name = "dm-" + ch.User
		}
		if len(want) > 0 && !want[name] && !want[ch.ID] {
			continue
		}
		msgs, err := history("conversations.history", url.Values{"channel": {ch.ID}})
		if err != nil && firstErr == nil {
			firstErr = err
		}
		var sb strings.Builder
		var emit func(m message, thread bool)
		emit = func(m message, thread bool) {
			text := m.Text
			for _, a := range m.Attachments {
				text += "\n" + a.Pretext + "\n" + a.Text + "\n" + a.Fallback
			}
			fmt.Fprintf(&sb, "%s %s: %s\n", m.TS, m.User, html.UnescapeString(text))
			for _, f := range m.Files {
				fname := "slack:#" + name + "/" + m.TS + "/" + f.Name
				switch {
				case f.Plain != "": // canvases and posts
					out = append(out, Target{Name: fname, Data: []byte(f.Plain), HasData: true})
				case f.URL != "" && textAttachment(f.Name, f.Mime, f.Size, maxSize):
					out = append(out, Target{Name: fname, Load: lazy(c, f.URL, hdr)})
				case f.Preview != "":
					out = append(out, Target{Name: fname, Data: []byte(f.Preview), HasData: true})
				}
			}
			if !thread && m.Replies > 0 {
				replies, _ := history("conversations.replies", url.Values{"channel": {ch.ID}, "ts": {m.TS}})
				for _, r := range replies {
					if r.TS != m.TS {
						emit(r, true)
					}
				}
			}
		}
		for i := len(msgs) - 1; i >= 0; i-- { // oldest first
			emit(msgs[i], false)
		}
		if sb.Len() > 0 {
			out = append(out, Target{Name: "slack:#" + name + ".txt", Data: []byte(sb.String()), HasData: true})
		}
	}
	return out, firstErr
}

// ---- Atlassian ----

func atlassianAuth(product string) map[string]string {
	env := func(k string) string {
		if v := os.Getenv(product + "_" + k); v != "" {
			return v
		}
		return os.Getenv("ATLASSIAN_" + k)
	}
	tok, user := env("TOKEN"), env("EMAIL")
	switch {
	case tok != "" && user != "":
		return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+tok))}
	case tok != "":
		return map[string]string{"Authorization": "Bearer " + tok}
	}
	return nil // anonymous: public instances
}

// splitSpec separates a base URL from its query (the scope options).
func splitSpec(spec string) (string, url.Values) {
	base, q, _ := strings.Cut(spec, "?")
	v, _ := url.ParseQuery(q)
	return strings.TrimRight(base, "/"), v
}

// JiraTargets returns one target per issue (summary, description,
// environment, comments) and one per text attachment.
func JiraTargets(ctx context.Context, spec string, maxSize int64, timeout time.Duration) ([]Target, error) {
	base, opt := splitSpec(spec)
	hdr := atlassianAuth("JIRA")
	c := &http.Client{Timeout: timeout * 3}
	jql := opt.Get("jql")
	if jql == "" {
		// the enhanced search rejects unbounded queries
		jql = "created >= -5200w"
		if p := opt.Get("project"); p != "" {
			jql = "project = \"" + p + "\""
		}
		jql += " ORDER BY created DESC"
	}
	type issue struct {
		Key    string `json:"key"`
		Fields struct {
			Summary     string `json:"summary"`
			Description string `json:"description"`
			Environment string `json:"environment"`
			Comment     struct {
				Comments []struct {
					Body   string `json:"body"`
					Author struct {
						Name string `json:"displayName"`
					} `json:"author"`
				} `json:"comments"`
			} `json:"comment"`
			Attachment []struct {
				Name    string `json:"filename"`
				Mime    string `json:"mimeType"`
				Size    int64  `json:"size"`
				Content string `json:"content"`
			} `json:"attachment"`
		} `json:"fields"`
	}
	fields := "summary,description,environment,comment,attachment"
	var issues []issue
	// Cloud: /search/jql with page tokens; Data Center: /search with startAt.
	enhanced := true
	token, start := "", 0
	for len(issues) < MaxSourceItems {
		var u string
		if enhanced {
			q := url.Values{"jql": {jql}, "fields": {fields}, "maxResults": {"100"}}
			if token != "" {
				q.Set("nextPageToken", token)
			}
			u = base + "/rest/api/2/search/jql?" + q.Encode()
		} else {
			q := url.Values{"jql": {jql}, "fields": {fields}, "maxResults": {"100"}, "startAt": {strconv.Itoa(start)}}
			u = base + "/rest/api/2/search?" + q.Encode()
		}
		b, err := collabGet(ctx, c, u, hdr)
		if err != nil && enhanced && len(issues) == 0 && strings.Contains(err.Error(), "HTTP 404") {
			enhanced = false
			continue
		}
		if err != nil {
			if len(issues) == 0 {
				return nil, err
			}
			break
		}
		var res struct {
			Issues []issue `json:"issues"`
			Next   string  `json:"nextPageToken"`
			Total  int     `json:"total"`
			Last   bool    `json:"isLast"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, fmt.Errorf("jira: %v", err)
		}
		issues = append(issues, res.Issues...)
		if len(res.Issues) == 0 || (enhanced && (res.Next == "" || res.Last)) {
			break
		}
		start += len(res.Issues)
		if !enhanced && start >= res.Total {
			break
		}
		token = res.Next
	}
	var out []Target
	for _, is := range issues {
		f := is.Fields
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s\n\n%s\n", f.Summary, f.Description)
		if f.Environment != "" {
			sb.WriteString(f.Environment + "\n")
		}
		for _, cm := range f.Comment.Comments {
			fmt.Fprintf(&sb, "\n%s:\n%s\n", cm.Author.Name, cm.Body)
		}
		out = append(out, Target{Name: "jira:" + is.Key + ".txt", Data: []byte(sb.String()), HasData: true})
		for _, a := range f.Attachment {
			if a.Content != "" && textAttachment(a.Name, a.Mime, a.Size, maxSize) {
				out = append(out, Target{Name: "jira:" + is.Key + "/" + a.Name, Load: lazy(c, a.Content, hdr)})
			}
		}
	}
	return out, nil
}

var (
	cfCDATA = regexp.MustCompile(`(?s)<!\[CDATA\[(.*?)\]\]>`)
	cfBlock = regexp.MustCompile(`(?i)<(/p|br\s*/?|/h[1-6]|/li|/tr|/pre|/div|ac:plain-text-body)>`)
	cfTag   = regexp.MustCompile(`(?s)<[^>]+>`)
)

// storageText renders Confluence storage XHTML as text: code macro bodies
// verbatim, block elements on their own lines, entities decoded.
func storageText(x string) string {
	x = cfCDATA.ReplaceAllStringFunc(x, func(m string) string {
		return "\n" + strings.NewReplacer("<", "\x00lt;", ">", "\x00gt;", "&", "\x00amp;").Replace(cfCDATA.FindStringSubmatch(m)[1]) + "\n"
	})
	x = cfBlock.ReplaceAllString(x, "\n")
	x = cfTag.ReplaceAllString(x, "")
	x = html.UnescapeString(x)
	return strings.NewReplacer("\x00lt;", "<", "\x00gt;", ">", "\x00amp;", "&").Replace(x)
}

// ConfluenceTargets returns one target per page or blog post (with its
// comments) and one per text attachment.
func ConfluenceTargets(ctx context.Context, spec string, maxSize int64, timeout time.Duration) ([]Target, error) {
	base, opt := splitSpec(spec)
	if u, err := url.Parse(base); err == nil && strings.HasSuffix(u.Host, ".atlassian.net") && !strings.HasSuffix(u.Path, "/wiki") {
		base += "/wiki"
	}
	hdr := atlassianAuth("CONFLUENCE")
	c := &http.Client{Timeout: timeout * 3}
	type content struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Space struct {
			Key string `json:"key"`
		} `json:"space"`
		Body struct {
			Storage struct {
				Value string `json:"value"`
			} `json:"storage"`
		} `json:"body"`
		Ext struct {
			Mime string `json:"mediaType"`
			Size int64  `json:"fileSize"`
		} `json:"extensions"`
		Links struct {
			Download string `json:"download"`
		} `json:"_links"`
	}
	list := func(path string, q url.Values) ([]content, error) {
		var out []content
		for start := 0; len(out) < MaxSourceItems; {
			q.Set("limit", "50")
			q.Set("start", strconv.Itoa(start))
			b, err := collabGet(ctx, c, base+path+"?"+q.Encode(), hdr)
			if err != nil {
				return out, err
			}
			var res struct {
				Results []content `json:"results"`
				Links   struct {
					Next string `json:"next"`
				} `json:"_links"`
			}
			if err := json.Unmarshal(b, &res); err != nil {
				return out, fmt.Errorf("confluence: %v", err)
			}
			out = append(out, res.Results...)
			if res.Links.Next == "" || len(res.Results) == 0 {
				break
			}
			start += len(res.Results)
		}
		return out, nil
	}
	var out []Target
	var firstErr error
	for _, typ := range []string{"page", "blogpost"} {
		q := url.Values{"type": {typ}, "expand": {"body.storage,space"}}
		if s := opt.Get("space"); s != "" {
			q.Set("spaceKey", s)
		}
		items, err := list("/rest/api/content", q)
		if err != nil {
			if len(items) == 0 && typ == "page" {
				return nil, err
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		for _, it := range items {
			name := "confluence:" + it.Space.Key + "/" + it.ID + "-" + strings.ReplaceAll(it.Title, "/", "_")
			text := it.Title + "\n\n" + storageText(it.Body.Storage.Value)
			comments, _ := list("/rest/api/content/"+it.ID+"/child/comment", url.Values{"expand": {"body.storage"}})
			for _, cm := range comments {
				text += "\n\n" + storageText(cm.Body.Storage.Value)
			}
			out = append(out, Target{Name: name + ".txt", Data: []byte(text), HasData: true})
			atts, _ := list("/rest/api/content/"+it.ID+"/child/attachment", url.Values{})
			for _, a := range atts {
				if a.Links.Download != "" && textAttachment(a.Title, a.Ext.Mime, a.Ext.Size, maxSize) {
					out = append(out, Target{Name: name + "/" + a.Title, Load: lazy(c, base+a.Links.Download, hdr)})
				}
			}
		}
	}
	return out, firstErr
}

// ---- Jenkins ----

// JenkinsTargets walks the jobs of an instance (through folders) and
// returns each job's config.xml and the console logs of its recent builds.
func JenkinsTargets(ctx context.Context, spec string, timeout time.Duration) ([]Target, error) {
	base := strings.TrimRight(spec, "/") + "/"
	var hdr map[string]string
	if u, t := os.Getenv("JENKINS_USER"), os.Getenv("JENKINS_TOKEN"); t != "" {
		hdr = map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+t))}
	}
	c := &http.Client{Timeout: timeout * 3}
	type job struct {
		Name string `json:"fullName"`
		URL  string `json:"url"`
		Jobs []any  `json:"jobs"`
	}
	var out []Target
	var walk func(u string, depth int) error
	jobs := 0
	walk = func(u string, depth int) error {
		b, err := collabGet(ctx, c, u+"api/json?tree=jobs[fullName,url,jobs[url]]", hdr)
		if err != nil {
			return err
		}
		var res struct {
			Jobs []job `json:"jobs"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return fmt.Errorf("jenkins: %v", err)
		}
		for _, j := range res.Jobs {
			if jobs >= MaxSourceItems {
				return nil
			}
			j.URL = sameOrigin(base, j.URL)
			if j.Jobs != nil { // a folder, organization or multibranch project
				if depth < 6 {
					walk(j.URL, depth+1)
				}
				continue
			}
			jobs++
			out = append(out, Target{Name: "jenkins:" + j.Name + "/config.xml", Load: lazy(c, j.URL+"config.xml", hdr)})
			if JenkinsBuilds <= 0 {
				continue
			}
			bb, err := collabGet(ctx, c, j.URL+"api/json?tree=builds[number,url]{0,"+strconv.Itoa(JenkinsBuilds)+"}", hdr)
			if err != nil {
				continue
			}
			var builds struct {
				Builds []struct {
					Number int    `json:"number"`
					URL    string `json:"url"`
				} `json:"builds"`
			}
			json.Unmarshal(bb, &builds)
			for _, bd := range builds.Builds {
				bu := j.URL + strconv.Itoa(bd.Number) + "/"
				n := "jenkins:" + j.Name + "/" + strconv.Itoa(bd.Number)
				out = append(out, Target{Name: n + "/console.log", Load: lazy(c, bu+"consoleText", hdr)},
					Target{Name: n + "/parameters.json", Load: lazy(c, bu+"api/json?tree=actions[parameters[name,value]]", hdr)})
			}
		}
		return nil
	}
	err := walk(base, 0)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return out, nil
}

// sameOrigin moves u onto base's scheme and host: Jenkins behind a proxy
// reports its own configured root URL.
func sameOrigin(base, u string) string {
	b, err1 := url.Parse(base)
	x, err2 := url.Parse(u)
	if err1 != nil || err2 != nil {
		return u
	}
	x.Scheme, x.Host = b.Scheme, b.Host
	if !strings.HasSuffix(x.Path, "/") {
		x.Path += "/"
	}
	return x.String()
}
