//! Lightweight, read-only terminal presentation for the private native Rust
//! Bridge trial. Rendering takes only typed aggregate counters and events;
//! no arbitrary text, IDs, paths, document content, credentials or output.
//! No process spawning, network, polling, animation or terminal mode changes.
use std::io::IsTerminal;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Status { Running, Waiting, Working, Completed, NeedsAttention }
impl Status {
    fn label(self)->&'static str{match self{Self::Running=>"Running",Self::Waiting=>"Waiting",Self::Working=>"Working",Self::Completed=>"Completed",Self::NeedsAttention=>"Needs attention"}}
    fn color(self)->&'static str{match self{Self::Running|Self::Working=>"1;36",Self::Waiting=>"1;34",Self::Completed=>"1;32",Self::NeedsAttention=>"1;33"}}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum LastEvent {NoActivity,Prepared,WaitingForRequest,Started,Completed,ReceiptConfirmed,NeedsAttention,Paused}
impl LastEvent{fn label(self)->&'static str{match self{Self::NoActivity=>"No activity yet",Self::Prepared=>"Ready to begin",Self::WaitingForRequest=>"Waiting for request",Self::Started=>"Work started",Self::Completed=>"Work finished",Self::ReceiptConfirmed=>"Result confirmed",Self::NeedsAttention=>"Review needed",Self::Paused=>"Paused safely"}}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum NextAction {WaitForRequests,ReviewNeedsAttention,CheckResults,StartPrivateTrial,StopRequested,None}
impl NextAction{fn label(self)->&'static str{match self{Self::WaitForRequests=>"Wait for reviewed requests.",Self::ReviewNeedsAttention=>"Review held work before retrying.",Self::CheckResults=>"Check the confirmed results.",Self::StartPrivateTrial=>"Start the private test.",Self::StopRequested=>"Wait for active work to finish.",Self::None=>"No action needed."}}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Lane {pub waiting:u64,pub working:u64,pub completed:u64,pub needs_attention:u64,pub abandoned:u64,pub failed:u64,pub last_event:LastEvent}
impl Lane{
    pub const fn new(waiting:u64,working:u64,completed:u64,needs_attention:u64,last_event:LastEvent)->Self{Self{waiting,working,completed,needs_attention,abandoned:0,failed:0,last_event}}
    pub const fn empty()->Self{Self::new(0,0,0,0,LastEvent::NoActivity)}
    pub fn status(self)->Status{if self.needs_attention>0||self.last_event==LastEvent::NeedsAttention{Status::NeedsAttention}else if self.working>0{Status::Working}else if self.waiting>0{Status::Waiting}else if self.completed>0{Status::Completed}else{Status::Waiting}}
    /// Count addressed terminal failures separately without mutating history.
    pub(crate) fn record_terminal(&mut self,state:&str,direct:bool,addressed:bool){
        match state{
            "COMPLETED" if direct||addressed=>{self.completed+=1;self.last_event=LastEvent::ReceiptConfirmed},
            "FAILED" if addressed=>{self.failed+=1;self.last_event=LastEvent::ReceiptConfirmed},
            "COMPLETED"=>{self.waiting+=1;self.last_event=LastEvent::Completed},
            _=>{self.needs_attention+=1;self.last_event=LastEvent::NeedsAttention}
        }
    }
    pub fn total(self)->u64{self.waiting.saturating_add(self.working).saturating_add(self.completed).saturating_add(self.needs_attention).saturating_add(self.abandoned).saturating_add(self.failed)}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Dashboard {pub status:Status,pub chatgpt:Lane,pub gemini:Lane,pub next_action:NextAction}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct RenderOptions {pub columns:usize,pub interactive:bool,pub no_color:bool}
impl RenderOptions{
    /// Query terminal width once. Redirected output stays plain, even if
    /// COLUMNS or TERM claim a color terminal. NO_COLOR presence disables all
    /// ANSI; an empty NO_COLOR value is treated as an explicit opt-out.
    pub fn detect_stdout()->Self{
        let interactive=std::io::stdout().is_terminal();
        let no_color=std::env::var_os("NO_COLOR").is_some()||std::env::var("TERM").is_ok_and(|v|v=="dumb");
        let mut columns=0usize;
        #[cfg(target_os="linux")]
        if interactive{
            let mut dimensions:libc::winsize=unsafe{std::mem::zeroed()};
            if unsafe{libc::ioctl(libc::STDOUT_FILENO,libc::TIOCGWINSZ,&mut dimensions)}==0{columns=dimensions.ws_col as usize;}
        }
        if columns==0{columns=std::env::var("COLUMNS").ok().and_then(|v|v.parse().ok()).filter(|n:&usize|*n>0).unwrap_or(80);}
        Self{columns,interactive,no_color}
    }
    fn color(self)->bool{self.interactive&&!self.no_color}
    fn width(self)->usize{self.columns.clamp(1,120)}
}

struct Screen{width:usize,color:bool,body:String}
impl Screen{
    fn line(&mut self,s:&str,style:Option<&str>){
        // All text is generated internally from ASCII constants and numbers.
        // Wrap at spaces; on extremely narrow terminals, split long words.
        let mut line=String::new();
        for word in s.split(' ').filter(|w|!w.is_empty()){
            if !line.is_empty()&&line.len()+1+word.len()>self.width{self.emit(&line,style);line.clear();}
            if word.len()>self.width{if !line.is_empty(){self.emit(&line,style);line.clear();}for chunk in word.as_bytes().chunks(self.width){let part=std::str::from_utf8(chunk).expect("ASCII dashboard");if part.len()==self.width{self.emit(part,style);}else{line.push_str(part);}}}
            else{if !line.is_empty(){line.push(' ');}line.push_str(word);}
        }
        if !line.is_empty(){self.emit(&line,style);}else if s.is_empty(){self.body.push('\n');}
    }
    fn emit(&mut self,s:&str,style:Option<&str>){if self.color{if let Some(code)=style{self.body.push_str("\x1b[");self.body.push_str(code);self.body.push('m');self.body.push_str(s);self.body.push_str("\x1b[0m\n");return;}}self.body.push_str(s);self.body.push('\n');}
    fn rule(&mut self){self.emit(&"-".repeat(self.width.min(64)),None);}
    fn lane(&mut self,name:&str,lane:Lane){
        let status=lane.status();self.line(&format!("{name} | {}",status.label()),Some(status.color()));
        if self.width>=42{
            self.line(&format!("Waiting {}   Working {}   Done {}   Review {}",lane.waiting,lane.working,lane.completed,lane.needs_attention),None);
        }else{
            self.line(&format!("Waiting {} | Working {}",lane.waiting,lane.working),None);
            self.line(&format!("Done {} | Review {}",lane.completed,lane.needs_attention),None);
        }
        if lane.failed>0{self.line(&format!("Failed {} (addressed)",lane.failed),None);}
        if lane.abandoned>0{self.line(&format!("Abandoned {} (no replay)",lane.abandoned),None);}
        if lane.total()>0&&self.width>=24{
            let bar_width=(self.width-15).min(24);
            // u128 avoids overflow. Saturating aggregate counts remain display
            // counters, never inferred claims about a measured success rate.
            let total=lane.waiting as u128+lane.working as u128+lane.completed as u128+lane.needs_attention as u128+lane.abandoned as u128+lane.failed as u128;
            let filled=((lane.completed as u128*bar_width as u128)/total) as usize;
            self.line(&format!("[{}{}] {}/{}", "#".repeat(filled),".".repeat(bar_width-filled),lane.completed,total),None);
        }
        self.line(&format!("Last: {}",lane.last_event.label()),None);
    }
}
/// Deterministic snapshot only; does not write or update terminal state.
/// ANSI styling supplements plain status words, never replaces them.
fn render_mode(dashboard:&Dashboard, options:RenderOptions,mode:&str)->String{
    let width=options.width();let mut screen=Screen{width,color:options.color(),body:String::new()};
    screen.line("ECLIPSE BRIDGE",Some("1;36"));
    // A small static bridge silhouette nods to the Python presentation. It
    // is decorative and entirely omitted when screen width is too narrow.
    if width>=32{screen.emit("o---|============|---o",Some("1;36"));}
    screen.line(mode,Some("1"));
    screen.line(&format!("Status: {}",dashboard.status.label()),Some(dashboard.status.color()));
    screen.rule();screen.lane("ChatGPT",dashboard.chatgpt);screen.rule();screen.lane("Gemini",dashboard.gemini);screen.rule();
    screen.line("Next",Some("1"));screen.line(dashboard.next_action.label(),None);
    screen.body
}
pub fn render(dashboard:&Dashboard,options:RenderOptions)->String{render_mode(dashboard,options,"Native Rust / Private test")}
pub fn render_stdout(dashboard:&Dashboard)->String{render(dashboard,RenderOptions::detect_stdout())}
pub fn render_production_stdout(dashboard:&Dashboard)->String{render_mode(dashboard,RenderOptions::detect_stdout(),"Native Rust / Background worker")}

#[cfg(test)]mod tests{
    use super::*;
    fn screen()->Dashboard{Dashboard{status:Status::Working,chatgpt:Lane::new(2,1,4,0,LastEvent::Started),gemini:Lane::new(0,0,2,1,LastEvent::NeedsAttention),next_action:NextAction::ReviewNeedsAttention}}
    fn plain_ansi(input:&str)->String{let mut out=String::new();let mut chars=input.chars();while let Some(c)=chars.next(){if c=='\x1b'{assert_eq!(chars.next(),Some('['));for q in chars.by_ref(){if q=='m'{break;}assert!(q.is_ascii_digit()||q==';');}}else{out.push(c);}}out}
    #[test]fn every_width_plain_and_color_respects_terminal_columns(){for w in 1..=150{let opts=RenderOptions{columns:w,interactive:true,no_color:false};let colored=render(&screen(),opts);let plain=render(&screen(),RenderOptions{no_color:true,..opts});assert_eq!(plain_ansi(&colored),plain);assert!(plain.lines().all(|s|s.len()<=w));assert!(!plain.contains('\x1b'));}}
    #[test]fn redirect_and_no_color_are_plain(){for (interactive,no_color) in [(false,false),(false,true),(true,true)]{let s=render(&screen(),RenderOptions{columns:36,interactive,no_color});assert!(!s.contains('\x1b'));assert!(s.contains("ChatGPT | Working"));assert!(s.contains("Gemini | Needs attention"));assert!(s.contains("Private test"));}}
    #[test]fn mobile_status_words_and_recent_counts_without_secrets(){let out=render(&screen(),RenderOptions{columns:32,interactive:false,no_color:false});assert!(out.contains("Waiting 2 | Working 1"));assert!(out.contains("Done 4 | Review 0"));assert!(out.contains("Last: Work started"));assert!(out.contains("Last: Review needed"));assert!(out.contains("Review held work before\nretrying."));for banned in ["fingerprint","token","secret","script","/root/","request_id","credential","\x1b"]{assert!(!out.contains(banned));}}
    #[test]fn plain_labels_are_complete_and_high_contrast_no_dim(){for status in [Status::Running,Status::Waiting,Status::Working,Status::Completed,Status::NeedsAttention]{let mut d=screen();d.status=status;let s=render(&d,RenderOptions{columns:80,interactive:true,no_color:false});assert!(plain_ansi(&s).contains(status.label()));assert!(!s.contains("\x1b[2m"));assert!(!s.contains("\x1b[8m"));assert!(!s.contains("\x1b[?"));}}
    #[test]fn counters_saturate_and_zero_is_not_fake_completion(){let l=Lane::new(u64::MAX,u64::MAX,u64::MAX,u64::MAX,LastEvent::NeedsAttention);assert_eq!(l.total(),u64::MAX);assert_eq!(l.status(),Status::NeedsAttention);let d=Dashboard{status:Status::Waiting,chatgpt:l,gemini:Lane::empty(),next_action:NextAction::WaitForRequests};let s=render(&d,RenderOptions{columns:24,interactive:false,no_color:true});assert!(s.lines().all(|l|l.len()<=24));assert!(s.contains("Gemini | Waiting"));assert!(!s.contains("0/0"));}
    #[test]fn addressed_failed_receipts_separate_from_review(){
        let mut l=Lane::empty();l.record_terminal("FAILED",true,true);l.record_terminal("FAILED",false,true);
        l.record_terminal("FAILED",true,false);l.record_terminal("FAILED",false,false);
        l.record_terminal("UNCERTAIN_HOLD",true,true);l.record_terminal("COMPLETED",true,false);
        assert_eq!((l.failed,l.needs_attention,l.completed,l.total()),(2,3,1,6));
        let mut addressed=Lane::empty();addressed.record_terminal("FAILED",true,true);
        assert_eq!((addressed.needs_attention,addressed.failed),(0,1));
        assert_ne!(addressed.status(),Status::NeedsAttention);
        let d=Dashboard{status:Status::Running,chatgpt:addressed,gemini:Lane::empty(),next_action:NextAction::WaitForRequests};
        let rendered=render(&d,RenderOptions{columns:80,interactive:false,no_color:true});
        assert!(rendered.contains("Failed 1 (addressed)"));assert!(rendered.contains("Review 0"));
    }
    #[test]fn deterministic_snapshot_no_animation(){let options=RenderOptions{columns:50,interactive:false,no_color:false};let d=screen();assert_eq!(render(&d,options),render(&d,options));}
}
