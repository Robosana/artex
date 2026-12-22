package osint

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
)

func baseFor(c candidate) (int, []string) {
	score := 10
	evidence := []string{}
	switch c.Origin {
	case "provided":
		score, evidence = 55, []string{"username exactly matches a supplied username"}
	case "email":
		score, evidence = 35, []string{"username is derived from the supplied email"}
	case "name":
		score, evidence = 30, []string{"username is derived from the supplied name"}
	case webSearchOrigin:
		score = 15
	}
	if c.FromSearch {
		evidence = append(evidence, webSearchEvidence)
	}
	return score, evidence
}

func firstError(current, next error) error {
	if current != nil || next == nil || errors.Is(next, errNotFound) {
		return current
	}
	return next
}

// ---- GitHub ----

type githubUser struct {
	Login         string `json:"login"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	AvatarURL     string `json:"avatar_url"`
	HTMLURL       string `json:"html_url"`
	Bio           string `json:"bio"`
	Location      string `json:"location"`
	Company       string `json:"company"`
	Blog          string `json:"blog"`
	TwitterHandle string `json:"twitter_username"`
}

func (u githubUser) account() Account {
	links := []string{}
	if u.Blog != "" {
		links = append(links, u.Blog)
	}
	if u.TwitterHandle != "" {
		links = append(links, "https://twitter.com/"+u.TwitterHandle)
	}
	return Account{
		Source:      "github",
		Username:    u.Login,
		DisplayName: u.Name,
		URL:         u.HTMLURL,
		AvatarURL:   u.AvatarURL,
		Bio:         u.Bio,
		Location:    u.Location,
		Company:     u.Company,
		Email:       u.Email,
		Links:       links,
	}
}

func (c *Checker) github(ctx context.Context, subject Subject, candidates []candidate) ([]Account, error) {
	base := strings.TrimRight(c.Endpoints.GitHub, "/")
	out := []Account{}
	var firstErr error
	for _, cand := range candidates {
		var u githubUser
		err := c.getJSON(ctx, base+"/users/"+url.PathEscape(cand.Username), &u)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			firstErr = firstError(firstErr, err)
			continue
		}
		a := u.account()
		base, evidence := baseFor(cand)
		a.Score, a.Evidence = subject.score(base, evidence, a)
		out = append(out, a)
	}
	if subject.Name != "" {
		var res struct {
			Items []struct {
				Login     string `json:"login"`
				AvatarURL string `json:"avatar_url"`
				HTMLURL   string `json:"html_url"`
			} `json:"items"`
		}
		err := c.getJSON(ctx, base+"/search/users?q="+url.QueryEscape(subject.Name)+"+in:name&per_page=5", &res)
		if err != nil {
			firstErr = firstError(firstErr, err)
		} else {
			for _, item := range res.Items {
				a := Account{Source: "github", Username: item.Login, URL: item.HTMLURL, AvatarURL: item.AvatarURL}
				a.Score, a.Evidence = subject.score(15, []string{"found by GitHub name search"}, a)
				out = append(out, a)
			}
		}
	}
	if subject.Email != "" {
		var res struct {
			Items []struct {
				Login     string `json:"login"`
				AvatarURL string `json:"avatar_url"`
				HTMLURL   string `json:"html_url"`
			} `json:"items"`
		}
		err := c.getJSON(ctx, base+"/search/users?q="+url.QueryEscape(subject.Email)+"+in:email&per_page=5", &res)
		if err != nil {
			firstErr = firstError(firstErr, err)
		} else {
			for _, item := range res.Items {
				a := Account{Source: "github", Username: item.Login, URL: item.HTMLURL, AvatarURL: item.AvatarURL}
				a.Score, a.Evidence = subject.score(60, []string{"GitHub account with the supplied public email"}, a)
				out = append(out, a)
			}
		}
	}
	return out, firstErr
}

// ---- GitLab ----

type gitlabUser struct {
	Username    string `json:"username"`
	Name        string `json:"name"`
	AvatarURL   string `json:"avatar_url"`
	WebURL      string `json:"web_url"`
	Bio         string `json:"bio"`
	Location    string `json:"location"`
	PublicEmail string `json:"public_email"`
	WebsiteURL  string `json:"website_url"`
}

func (u gitlabUser) account() Account {
	links := []string{}
	if u.WebsiteURL != "" {
		links = append(links, u.WebsiteURL)
	}
	return Account{
		Source:      "gitlab",
		Username:    u.Username,
		DisplayName: u.Name,
		URL:         u.WebURL,
		AvatarURL:   u.AvatarURL,
		Bio:         u.Bio,
		Location:    u.Location,
		Email:       u.PublicEmail,
		Links:       links,
	}
}

func (c *Checker) gitlab(ctx context.Context, subject Subject, candidates []candidate) ([]Account, error) {
	base := strings.TrimRight(c.Endpoints.GitLab, "/")
	out := []Account{}
	var firstErr error
	for _, cand := range candidates {
		var users []gitlabUser
		err := c.getJSON(ctx, base+"/users?username="+url.QueryEscape(cand.Username), &users)
		if err != nil {
			firstErr = firstError(firstErr, err)
			continue
		}
		for _, u := range users {
			a := u.account()
			base, evidence := baseFor(cand)
			a.Score, a.Evidence = subject.score(base, evidence, a)
			out = append(out, a)
		}
	}
	if subject.Name != "" {
		var users []gitlabUser
		err := c.getJSON(ctx, base+"/users?search="+url.QueryEscape(subject.Name)+"&per_page=5", &users)
		if err != nil {
			firstErr = firstError(firstErr, err)
		} else {
			for _, u := range users {
				a := u.account()
				a.Score, a.Evidence = subject.score(15, []string{"found by GitLab name search"}, a)
				out = append(out, a)
			}
		}
	}
	return out, firstErr
}

// ---- Gravatar ----

type gravatarResponse struct {
	Entry []struct {
		PreferredUsername string `json:"preferredUsername"`
		DisplayName       string `json:"displayName"`
		ProfileURL        string `json:"profileUrl"`
		AboutMe           string `json:"aboutMe"`
		CurrentLocation   string `json:"currentLocation"`
		Name              struct {
			GivenName  string `json:"givenName"`
			FamilyName string `json:"familyName"`
		} `json:"name"`
		Photos []struct {
			Value string `json:"value"`
		} `json:"photos"`
		Accounts []struct {
			Service string `json:"service"`
			URL     string `json:"url"`
		} `json:"accounts"`
		URLs []struct {
			Title string `json:"title"`
			Value string `json:"value"`
		} `json:"urls"`
	} `json:"entry"`
}

func (c *Checker) gravatar(ctx context.Context, subject Subject) ([]Account, error) {
	if subject.Email == "" {
		return nil, nil
	}
	// Gravatar's profile endpoint accepts the MD5 of the normalized email.
	// This is an identifier, not a password hash; MD5 is used because that is
	// the public API's documented format.
	sum := md5.Sum([]byte(subject.Email))
	hash := hex.EncodeToString(sum[:])
	var res gravatarResponse
	err := c.getJSON(ctx, strings.TrimRight(c.Endpoints.Gravatar, "/")+"/"+hash+".json", &res)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(res.Entry) == 0 {
		return nil, nil
	}
	entry := res.Entry[0]
	name := entry.DisplayName
	if name == "" {
		name = strings.TrimSpace(entry.Name.GivenName + " " + entry.Name.FamilyName)
	}
	links := []string{}
	for _, a := range entry.Accounts {
		if a.URL != "" {
			links = append(links, a.URL)
		}
	}
	for _, u := range entry.URLs {
		if u.Value != "" {
			links = append(links, u.Value)
		}
	}
	avatar := ""
	if len(entry.Photos) > 0 {
		avatar = entry.Photos[0].Value
	}
	a := Account{
		Source:      "gravatar",
		Username:    entry.PreferredUsername,
		DisplayName: name,
		URL:         entry.ProfileURL,
		AvatarURL:   avatar,
		Bio:         entry.AboutMe,
		Location:    entry.CurrentLocation,
		Links:       links,
	}
	if a.URL == "" {
		a.URL = strings.TrimRight(c.Endpoints.Gravatar, "/") + "/" + hash
	}
	a.Score, a.Evidence = subject.score(70, []string{"Gravatar profile for the supplied email"}, a)
	return []Account{a}, nil
}

// ---- Keybase ----

type keybaseResponse struct {
	Status struct {
		Name string `json:"name"`
	} `json:"status"`
	Them *struct {
		Basics struct {
			Username string `json:"username"`
		} `json:"basics"`
		Profile struct {
			FullName string `json:"full_name"`
			Location string `json:"location"`
			Bio      string `json:"bio"`
		} `json:"profile"`
		Pictures struct {
			Primary struct {
				URL string `json:"url"`
			} `json:"primary"`
		} `json:"pictures"`
		Proofs struct {
			All []struct {
				ServiceURL string `json:"service_url"`
				ProofURL   string `json:"proof_url"`
			} `json:"all"`
		} `json:"proofs_summary"`
	} `json:"them"`
}

func (c *Checker) keybase(ctx context.Context, subject Subject, candidates []candidate) ([]Account, error) {
	base := strings.TrimRight(c.Endpoints.Keybase, "/")
	out := []Account{}
	var firstErr error
	for _, cand := range candidates {
		var res keybaseResponse
		err := c.getJSON(ctx, base+"/_/api/1.0/user/lookup.json?username="+url.QueryEscape(cand.Username), &res)
		if err != nil {
			firstErr = firstError(firstErr, err)
			continue
		}
		if res.Them == nil {
			continue
		}
		them := res.Them
		links := []string{}
		for _, p := range them.Proofs.All {
			if p.ServiceURL != "" {
				links = append(links, p.ServiceURL)
			}
		}
		a := Account{
			Source:      "keybase",
			Username:    them.Basics.Username,
			DisplayName: them.Profile.FullName,
			URL:         "https://keybase.io/" + them.Basics.Username,
			AvatarURL:   them.Pictures.Primary.URL,
			Bio:         them.Profile.Bio,
			Location:    them.Profile.Location,
			Links:       links,
		}
		base, evidence := baseFor(cand)
		a.Score, a.Evidence = subject.score(base, evidence, a)
		out = append(out, a)
	}
	return out, firstErr
}

// ---- Hacker News ----

func (c *Checker) hackerNews(ctx context.Context, subject Subject, candidates []candidate) ([]Account, error) {
	base := strings.TrimRight(c.Endpoints.HackerNews, "/")
	out := []Account{}
	var firstErr error
	for _, cand := range candidates {
		var u *struct {
			ID    string `json:"id"`
			About string `json:"about"`
			Karma int    `json:"karma"`
		}
		err := c.getJSON(ctx, base+"/v0/user/"+url.PathEscape(cand.Username)+".json", &u)
		if err != nil {
			firstErr = firstError(firstErr, err)
			continue
		}
		if u == nil || u.ID == "" {
			continue
		}
		a := Account{
			Source:   "hackernews",
			Username: u.ID,
			URL:      "https://news.ycombinator.com/user?id=" + url.QueryEscape(u.ID),
			Bio:      u.About,
		}
		base, evidence := baseFor(cand)
		a.Score, a.Evidence = subject.score(base, evidence, a)
		out = append(out, a)
	}
	return out, firstErr
}

// ---- Reddit ----

func (c *Checker) reddit(ctx context.Context, subject Subject, candidates []candidate) ([]Account, error) {
	base := strings.TrimRight(c.Endpoints.Reddit, "/")
	out := []Account{}
	var firstErr error
	for _, cand := range candidates {
		var res struct {
			Data struct {
				Name      string `json:"name"`
				IconImg   string `json:"icon_img"`
				Subreddit struct {
					Title             string `json:"title"`
					PublicDescription string `json:"public_description"`
				} `json:"subreddit"`
			} `json:"data"`
		}
		err := c.getJSON(ctx, base+"/user/"+url.PathEscape(cand.Username)+"/about.json", &res)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			firstErr = firstError(firstErr, err)
			continue
		}
		if res.Data.Name == "" {
			continue
		}
		bio := res.Data.Subreddit.PublicDescription
		if bio == "" {
			bio = res.Data.Subreddit.Title
		}
		a := Account{
			Source:      "reddit",
			Username:    res.Data.Name,
			DisplayName: res.Data.Name,
			URL:         "https://www.reddit.com/user/" + url.PathEscape(res.Data.Name),
			AvatarURL:   res.Data.IconImg,
			Bio:         bio,
		}
		base, evidence := baseFor(cand)
		a.Score, a.Evidence = subject.score(base, evidence, a)
		out = append(out, a)
	}
	return out, firstErr
}
