import { FormEvent, useEffect, useRef, useState } from 'react'
import { Link, Navigate, Route, Routes, useNavigate, useParams } from 'react-router-dom'
import { downloadCSV, fmtDate, fmtDuration, fmtTime, request, Session, User } from './api'
import { LanguageSelector, useLanguage } from './i18n'

function App() {
  const { t } = useLanguage()
  const [user, setUser] = useState<User | null>(null)
  const [loaded, setLoaded] = useState(false)
  const refresh = () => request<{ user: User }>('/auth/me').then((r) => setUser(r.user)).catch(() => setUser(null)).finally(() => setLoaded(true))
  useEffect(() => { void refresh() }, [])
  if (!loaded) return <div className="loading">{t('loading')}</div>
  return <Routes>
    <Route path="/login" element={user ? <Navigate to="/" replace /> : <Login onLogin={(next) => setUser(next)} />} />
    <Route path="/register" element={user ? <Navigate to="/" replace /> : <Register />} />
    <Route path="/*" element={!user ? <Navigate to="/login" replace /> : <Shell user={user} onLogout={() => setUser(null)} /> } />
  </Routes>
}

function Login({ onLogin }: { onLogin: (user: User) => void }) {
  const { t } = useLanguage()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const navigate = useNavigate()
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('')
    const form = new FormData(event.currentTarget)
    try {
      const result = await request<{ user: User }>('/auth/login', { method: 'POST', body: JSON.stringify({ username: form.get('username'), password: form.get('password') }) })
      onLogin(result.user); navigate('/')
    } catch (e) { setError(e instanceof Error ? e.message : t('unableSignIn')) } finally { setBusy(false) }
  }
  return <main className="login-page"><section className="login-card"><div className="auth-language"><LanguageSelector /></div><div className="brand-mark">C</div><p className="eyebrow">{t('campusServices')}</p><h1>{t('welcomeBack')}</h1><p className="muted">{t('signInDescription')}</p>
    <form onSubmit={submit} className="stack"><label>{t('username')}<input name="username" autoComplete="username" required autoFocus /></label><label>{t('password')}<input name="password" type="password" autoComplete="current-password" required /></label>{error && <div className="alert">{error}</div>}<button className="button primary full" disabled={busy}>{busy ? t('signingIn') : t('signIn')}</button></form>
    <p className="small muted center">{t('newStudent')} <Link className="auth-link" to="/register">{t('createAccount')}</Link></p>
  </section></main>
}

function Register() {
  const { t } = useLanguage()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [ready, setReady] = useState(false)
  const [complete, setComplete] = useState(false)
  useEffect(() => {
    void request<void>('/auth/csrf').then(() => setReady(true)).catch((e) => setError(e instanceof Error ? e.message : t('unablePrepareRegistration')))
  }, [])
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true); setError('')
    const form = new FormData(event.currentTarget)
    const password = String(form.get('password') ?? '')
    if (password !== form.get('confirm_password')) {
      setError(t('passwordsDontMatch'))
      setBusy(false)
      return
    }
    try {
      await request('/auth/register', { method: 'POST', body: JSON.stringify({ full_name: form.get('full_name'), username: form.get('username'), group_name: form.get('group_name'), password }) })
      setComplete(true)
    } catch (e) { setError(e instanceof Error ? e.message : t('unableCreateAccount')) } finally { setBusy(false) }
  }
  return <main className="login-page"><section className="login-card"><div className="auth-language"><LanguageSelector /></div><div className="brand-mark">C</div><p className="eyebrow">{t('campusServices')}</p><h1>{t('createYourAccount')}</h1><p className="muted">{t('registerDescription')}</p>
    {complete ? <><div className="success">{t('accountReady')}</div><Link className="button primary full auth-submit" to="/login">{t('goToSignIn')}</Link></> : <form onSubmit={submit} className="stack">
      <label>{t('fullName')}<input name="full_name" autoComplete="name" required maxLength={200} /></label>
      <label>{t('username')}<input name="username" autoComplete="username" required maxLength={100} /></label>
      <label>{t('groupOptional')}<input name="group_name" maxLength={100} /></label>
      <label>{t('password')}<input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={1024} required /></label>
      <label>{t('confirmPassword')}<input name="confirm_password" type="password" autoComplete="new-password" minLength={12} maxLength={1024} required /></label>
      <Alert message={error} />
      <button className="button primary full" disabled={busy || !ready}>{busy ? t('creatingAccount') : ready ? t('register') : t('preparingRegistration')}</button>
    </form>}
    {!complete && <p className="small muted center">{t('alreadyHaveAccount')} <Link className="auth-link" to="/login">{t('signIn')}</Link></p>}
  </section></main>
}

function Shell({ user, onLogout }: { user: User; onLogout: () => void }) {
  const { t } = useLanguage()
  const navigate = useNavigate()
  async function logout() { try { await request('/auth/logout', { method: 'POST' }) } finally { onLogout(); navigate('/login') } }
  return <div className="app-shell"><aside className="sidebar"><Link to="/" className="brand"><span className="brand-mark">C</span><span>Campus<span className="brand-light">Track</span></span></Link>
    <div className="nav-label">{t('workspace')}</div><Link className="nav-link" to="/">{user.role === 'admin' ? t('overview') : t('myAttendance')}</Link>{user.role === 'admin' && <><Link className="nav-link" to="/students">{t('students')}</Link><Link className="nav-link" to="/attendance">{t('attendance')}</Link><Link className="nav-link" to="/audit">{t('auditTrail')}</Link></>}
    <div className="sidebar-language"><LanguageSelector /></div>
    <div className="sidebar-bottom"><div className="avatar">{user.full_name.slice(0, 1).toUpperCase()}</div><div className="profile"><strong>{user.full_name}</strong><span>{user.role === 'admin' ? t('administrator') : user.group_name || t('student')}</span></div><button className="icon-button" title={t('signOut')} aria-label={t('signOut')} onClick={() => void logout()}>↗</button></div></aside>
    <main className="main-content"><Routes><Route path="/" element={user.role === 'admin' ? <AdminOverview /> : <StudentHome user={user} />} /><Route path="/students" element={user.role === 'admin' ? <Students /> : <Navigate to="/" />} /><Route path="/students/:id" element={user.role === 'admin' ? <StudentProfile /> : <Navigate to="/" />} /><Route path="/attendance" element={user.role === 'admin' ? <Attendance /> : <Navigate to="/" />} /><Route path="/audit" element={user.role === 'admin' ? <Audit /> : <Navigate to="/" />} /><Route path="*" element={<Navigate to="/" replace />} /></Routes></main>
  </div>
}

function PageTitle({ eyebrow, title, action }: { eyebrow: string; title: string; action?: React.ReactNode }) { return <header className="page-title"><div><p className="eyebrow">{eyebrow}</p><h1>{title}</h1></div>{action}</header> }
function Alert({ message }: { message: string }) { return message ? <div className="alert">{message}</div> : null }

function StudentHome({ user }: { user: User }) {
  const { t, locale, language } = useLanguage()
  const [data, setData] = useState<{ status: string; active_session: boolean; check_in_at: string | null; check_out_at: string | null; today_seconds: number; server_time: string } | null>(null)
  const [sessions, setSessions] = useState<Session[]>([])
  const [historyMore, setHistoryMore] = useState(false)
  const [error, setError] = useState('')
  const [clock, setClock] = useState(0)
  const clockAnchor = useRef({ epoch: 0, monotonic: 0 })
  const [statistics, setStatistics] = useState({ weekly_seconds: 0, monthly_seconds: 0 })
  const load = () => Promise.all([request<NonNullable<typeof data>>('/student/dashboard'), request<{ items: Session[]; total: number }>('/student/attendance?limit=20&offset=0'), request<typeof statistics>('/student/statistics')]).then(([dashboard, history, stats]) => { clockAnchor.current = { epoch: Date.parse(dashboard.server_time), monotonic: performance.now() }; setClock(clockAnchor.current.epoch); setData(dashboard); setSessions(history.items); setHistoryMore(history.total > history.items.length); setStatistics(stats) }).catch((e) => setError(e.message))
  useEffect(() => { void load(); const interval = window.setInterval(() => setClock(clockAnchor.current.epoch + performance.now() - clockAnchor.current.monotonic), 1000); return () => window.clearInterval(interval) }, [])
  async function record(action: 'check-in' | 'check-out') { setError(''); try { await request(`/student/attendance/${action}`, { method: 'POST', body: '{}' }); await load() } catch (e) { setError(e instanceof Error ? e.message : t('couldNotRecordAttendance')) } }
  async function loadOlder() { try { const next = await request<{ items: Session[]; total: number }>(`/student/attendance?limit=20&offset=${sessions.length}`); setSessions((current) => [...current, ...next.items]); setHistoryMore(next.total > sessions.length + next.items.length) } catch (e) { setError(e instanceof Error ? e.message : t('couldNotLoadHistory')) } }
  const elapsed = data?.active_session && data.check_in_at ? Math.max(0, Math.floor((clock - new Date(data.check_in_at).getTime()) / 1000)) : data?.today_seconds ?? 0
  return <><PageTitle eyebrow={t('studentWorkspace')} title={`${t('goodDay')}, ${user.full_name.split(' ')[0]}`} action={<span className="date-pill">{data ? new Intl.DateTimeFormat(locale, { timeZone: 'Asia/Almaty', dateStyle: 'full' }).format(new Date(clock)) : t('loadingDate')}</span>} /><Alert message={error} />
    <section className={`status-card ${data?.active_session ? 'present' : ''}`}><div className="status-copy"><span className={`status-dot ${data?.active_session ? 'green' : ''}`}></span><span>{data?.active_session ? t('currentlyAtUniversity') : data?.status === 'completed' ? t('sessionCompleted') : t('currentlyOutside')}</span><h2>{data?.active_session ? t('attendanceInProgress') : data?.status === 'completed' ? t('youCheckedOut') : t('readyWhenYouAre')}</h2><p>{data?.active_session ? t('checkedInAtElapsed', { time: fmtTime(data.check_in_at, locale), duration: fmtDuration(elapsed, language) }) : data?.status === 'completed' ? t('lastDepartureAt', { time: fmtTime(data.check_out_at, locale) }) : t('checkInWhenArrive')}</p></div><button className={`button ${data?.active_session ? 'danger' : 'primary'} check-button`} onClick={() => void record(data?.active_session ? 'check-out' : 'check-in')} disabled={!data}>{data?.active_session ? t('checkOut') : t('checkIn')} <span>→</span></button></section>
    <div className="stats-grid"><Stat label={t('todaysAttendance')} value={fmtDuration(data?.today_seconds ?? 0, language)} hint={t('completedTimeToday')} /><Stat label={t('thisWeek')} value={fmtDuration(statistics.weekly_seconds, language)} hint={t('previousSevenDays')} /><Stat label={t('thisMonth')} value={fmtDuration(statistics.monthly_seconds, language)} hint={t('currentMonth')} /></div>
    <div className="stats-grid"><Stat label={t('lastCheckIn')} value={fmtTime(data?.check_in_at, locale)} hint={t('timezoneAlmaty')} /><Stat label={t('lastCheckOut')} value={fmtTime(data?.check_out_at, locale)} hint={t('timezoneAlmaty')} /></div>
    <section className="panel"><div className="panel-heading"><div><p className="eyebrow">{t('yourRecord')}</p><h2>{t('attendanceHistory')}</h2></div></div><SessionTable sessions={sessions} />{historyMore&&<button className="button secondary history-more" onClick={()=>void loadOlder()}>{t('loadOlderRecords')}</button>}</section>
  </>
}

function Stat({ label, value, hint }: { label: string; value: string; hint: string }) { return <article className="stat-card"><p className="eyebrow">{label}</p><strong>{value}</strong><span>{hint}</span></article> }

function SessionTable({ sessions, student = true, onCorrect }: { sessions: Session[]; student?: boolean; onCorrect?: (session: Session) => void }) {
  const { t, locale, language } = useLanguage()
  return <div className="table-scroll"><table><thead><tr>{!student && <th>{t('studentColumn')}</th>}<th>{t('date')}</th><th>{t('checkInColumn')}</th><th>{t('checkOutColumn')}</th><th>{t('duration')}</th>{onCorrect && <th></th>}</tr></thead><tbody>
    {sessions.map((s) => <tr key={s.id}>{!student && <td><strong>{s.full_name}</strong><span className="sub-cell">{s.username} · {s.group_name || t('noGroup')}</span></td>}<td>{fmtDate(s.check_in_at, locale)}</td><td>{fmtTime(s.check_in_at, locale)}</td><td>{s.check_out_at ? fmtTime(s.check_out_at, locale) : <span className="badge warning">{t('incomplete')}</span>}</td><td>{s.check_out_at ? fmtDuration(s.duration_seconds, language) : '—'}</td>{onCorrect && <td><button className="text-button" onClick={() => onCorrect(s)}>{t('correct')}</button></td>}</tr>)}
    {!sessions.length && <tr><td className="empty" colSpan={onCorrect ? 6 : student ? 4 : 5}>{t('noAttendanceRecords')}</td></tr>}
  </tbody></table></div>
}

function Pager({ offset, limit, total, onPage }: { offset: number; limit: number; total: number; onPage: (offset: number) => void }) {
  const { t } = useLanguage()
  if (total <= limit) return null
  return <div className="pager"><span>{t('pagerRange', { start: offset + 1, end: Math.min(offset + limit, total), total })}</span><div><button className="button secondary" disabled={offset === 0} onClick={() => onPage(Math.max(0, offset - limit))}>{t('previous')}</button><button className="button secondary" disabled={offset + limit >= total} onClick={() => onPage(offset + limit)}>{t('next')}</button></div></div>
}

function AdminOverview() {
  const { t, locale, language } = useLanguage()
  const [stats, setStats] = useState<Record<string, number> | null>(null); const [error,setError]=useState('')
  useEffect(()=>{void request<Record<string,number>>('/admin/dashboard').then(setStats).catch(e=>setError(e.message))},[])
  return <><PageTitle eyebrow={t('administration')} title={t('overview')} action={<span className="date-pill">{new Intl.DateTimeFormat(locale,{timeZone:'Asia/Almaty',dateStyle:'full'}).format(new Date())}</span>} /><Alert message={error}/><div className="stats-grid four"><Stat label={t('registeredStudents')} value={String(stats?.total_students ?? '—')} hint={t('activeAccounts')} /><Stat label={t('currentlyPresent')} value={String(stats?.currently_present ?? '—')} hint={t('activeSessions')} /><Stat label={t('completedToday')} value={String(stats?.completed_today ?? '—')} hint={t('studentsCompletedSession')} /><Stat label={t('attendanceHoursToday')} value={fmtDuration(stats?.attendance_seconds_today ?? 0, language)} hint={t('incompleteSessions', { count: stats?.incomplete_today ?? 0 })} /><Stat label={t('attendanceThisMonth')} value={fmtDuration(stats?.attendance_seconds_month ?? 0, language)} hint={t('completedTimeThisMonth')} /></div><div className="panel welcome-panel"><p className="eyebrow">{t('attendanceManagement')}</p><h2>{t('everythingInOnePlace')}</h2><p className="muted">{t('manageAccountsReviewAttendance')}</p><div className="quick-links"><Link to="/students" className="button secondary">{t('manageStudents')}</Link><Link to="/attendance" className="button secondary">{t('reviewAttendance')}</Link></div></div></>
}

function Students() {
  const { t } = useLanguage()
  const [items,setItems]=useState<Array<{id:string;username:string;full_name:string;group_name:string;is_active:boolean}>>([]);const [search,setSearch]=useState('');const [group,setGroup]=useState('');const [offset,setOffset]=useState(0);const [total,setTotal]=useState(0);const [error,setError]=useState('');const [message,setMessage]=useState('')
  const load=()=>request<{items:typeof items;total:number}>(`/admin/students?limit=25&offset=${offset}&search=${encodeURIComponent(search)}&group=${encodeURIComponent(group)}`).then(r=>{setItems(r.items);setTotal(r.total)}).catch(e=>setError(e.message))
  useEffect(()=>{void load()},[search,group,offset])
  async function create(event:FormEvent<HTMLFormElement>){event.preventDefault();setError('');const formElement=event.currentTarget;const form=new FormData(formElement);try{await request('/admin/students',{method:'POST',body:JSON.stringify({username:form.get('username'),full_name:form.get('full_name'),group_name:form.get('group_name'),password:form.get('password')})});formElement.reset();setMessage(t('studentCreated'));await load()}catch(e){setError(e instanceof Error?e.message:t('couldNotCreateStudent'))}}
  async function deactivate(id:string){if(!window.confirm(t('deactivateConfirm')))return;try{await request(`/admin/students/${id}/deactivate`,{method:'PATCH',body:'{}'});await load()}catch(e){setError(e instanceof Error?e.message:t('couldNotDeactivate'))}}
  async function reset(id:string){const password=window.prompt(t('tempPasswordPrompt'));if(!password)return;try{await request(`/admin/students/${id}/reset-password`,{method:'POST',body:JSON.stringify({password})});setMessage(t('passwordReset'))}catch(e){setError(e instanceof Error?e.message:t('couldNotResetPassword'))}}
  async function edit(s:typeof items[number]){const full_name=window.prompt(t('fullNamePrompt'),s.full_name);if(full_name===null)return;const username=window.prompt(t('usernamePrompt'),s.username);if(username===null)return;const group_name=window.prompt(t('groupPrompt'),s.group_name);if(group_name===null)return;try{await request(`/admin/students/${s.id}`,{method:'PUT',body:JSON.stringify({full_name,username,group_name})});setMessage(t('studentUpdated'));await load()}catch(e){setError(e instanceof Error?e.message:t('couldNotUpdateStudent'))}}
  async function exportCSV(){const params=new URLSearchParams({search,group});try{await downloadCSV(`/admin/students/export?${params}`,'students.csv')}catch(e){setError(e instanceof Error?e.message:t('unableExportStudents'))}}
  return <><PageTitle eyebrow={t('administration')} title={t('students')} action={<button className="button secondary" onClick={()=>void exportCSV()}>{t('exportCSV')}</button>} /><Alert message={error}/>{message&&<div className="success">{message}</div>}<section className="panel"><div className="panel-heading"><div><p className="eyebrow">{t('newAccount')}</p><h2>{t('createStudent')}</h2></div></div><form onSubmit={create} className="form-grid"><label>{t('fullName')}<input name="full_name" required /></label><label>{t('username')}<input name="username" required /></label><label>{t('group')}<input name="group_name" /></label><label>{t('temporaryPassword')}<input name="password" type="password" minLength={12} required /></label><button className="button primary">{t('createStudentButton')}</button></form></section><section className="panel"><div className="panel-heading"><div><p className="eyebrow">{t('directory')}</p><h2>{t('studentAccounts')}</h2></div><div className="filters"><input className="search" placeholder={t('searchNameUsername')} value={search} onChange={e=>{setSearch(e.target.value);setOffset(0)}} /><input className="search" placeholder={t('filterByGroup')} value={group} onChange={e=>{setGroup(e.target.value);setOffset(0)}} /></div></div><div className="table-scroll"><table><thead><tr><th>{t('studentColumn')}</th><th>{t('username')}</th><th>{t('group')}</th><th>{t('status')}</th><th>{t('actions')}</th></tr></thead><tbody>{items.map(s=><tr key={s.id}><td><Link className="student-name-link" to={`/students/${s.id}`}>{s.full_name}</Link></td><td>{s.username}</td><td>{s.group_name||'—'}</td><td><span className={`badge ${s.is_active?'good':'muted-badge'}`}>{s.is_active?t('active'):t('inactive')}</span></td><td className="actions"><button className="text-button" onClick={()=>void edit(s)}>{t('edit')}</button><button className="text-button" onClick={()=>void reset(s.id)}>{t('resetPassword')}</button>{s.is_active&&<button className="text-button danger-text" onClick={()=>void deactivate(s.id)}>{t('deactivate')}</button>}</td></tr>)}{!items.length&&<tr><td className="empty" colSpan={5}>{t('noStudents')}</td></tr>}</tbody></table></div><Pager offset={offset} limit={25} total={total} onPage={setOffset}/></section></>
}

type DailyAttendance = { date: string; duration_seconds: number; session_count: number }

function StudentProfile() {
  const { t, locale, language } = useLanguage()
  const { id = '' } = useParams()
  const [student, setStudent] = useState<{ id: string; username: string; full_name: string; group_name: string; is_active: boolean } | null>(null)
  const [days, setDays] = useState<DailyAttendance[]>([])
  const [dailyTotal, setDailyTotal] = useState(0)
  const [dayOffset, setDayOffset] = useState(0)
  const [selectedDate, setSelectedDate] = useState('')
  const [selectedDay, setSelectedDay] = useState<DailyAttendance | null>(null)
  const [sessions, setSessions] = useState<Session[]>([])
  const [sessionOffset, setSessionOffset] = useState(0)
  const [sessionTotal, setSessionTotal] = useState(0)
  const [error, setError] = useState('')

  useEffect(() => {
    void request<typeof student>(`/admin/students/${id}`).then(setStudent).catch(e => setError(e.message))
  }, [id])
  useEffect(() => {
    void request<{ items: DailyAttendance[]; total: number }>(`/admin/students/${id}/attendance/daily?limit=25&offset=${dayOffset}`).then(r => { setDays(r.items); setDailyTotal(r.total) }).catch(e => setError(e.message))
  }, [id, dayOffset])
  useEffect(() => {
    if (!selectedDate) {
      setSelectedDay(null)
      setSessions([])
      setSessionTotal(0)
      return
    }
    setSelectedDay(null)
    setSessions([])
    setSessionTotal(0)
    void Promise.all([
      request<{ items: DailyAttendance[] }>(`/admin/students/${id}/attendance/daily?date=${encodeURIComponent(selectedDate)}`),
      request<{ items: Session[]; total: number }>(`/admin/attendance?student_id=${encodeURIComponent(id)}&date=${encodeURIComponent(selectedDate)}&limit=25&offset=${sessionOffset}`),
    ]).then(([daily, attendance]) => {
      setSelectedDay(daily.items[0] ?? { date: selectedDate, duration_seconds: 0, session_count: 0 })
      setSessions(attendance.items)
      setSessionTotal(attendance.total)
    }).catch(e => setError(e.message))
  }, [id, selectedDate, sessionOffset])

  if (!student) return <><PageTitle eyebrow={t('administration')} title={t('studentProfile')} /><Alert message={error || t('loading')} /></>
  return <>
    <PageTitle eyebrow={t('administration')} title={student.full_name} action={<Link className="button secondary" to="/students">{t('backToStudents')}</Link>} />
    <Alert message={error} />
    <section className="panel student-profile-card">
      <div className="avatar">{student.full_name.slice(0, 1).toUpperCase()}</div>
      <div><p className="eyebrow">{t('studentProfile')}</p><h2>{student.full_name}</h2><p className="muted">{student.username} · {student.group_name || t('noGroup')}</p></div>
      <span className={`badge ${student.is_active ? 'good' : 'muted-badge'}`}>{student.is_active ? t('active') : t('inactive')}</span>
    </section>
    <section className="panel">
      <div className="panel-heading"><div><p className="eyebrow">{t('dailyAttendance')}</p><h2>{t('attendanceHistory')}</h2></div>
        <label className="date-filter">{t('selectDate')}<input type="date" value={selectedDate} onChange={e => { setSelectedDate(e.target.value); setSessionOffset(0) }} /></label>
      </div>
      {selectedDate && selectedDay && <div className="selected-day-summary"><Stat label={t('totalAttended')} value={fmtDuration(selectedDay.duration_seconds, language)} hint={fmtDate(`${selectedDate}T12:00:00+05:00`, locale)} /></div>}
      <div className="table-scroll"><table><thead><tr><th>{t('date')}</th><th>{t('totalAttended')}</th><th>{t('sessions')}</th></tr></thead><tbody>
        {days.map(day => <tr key={day.date}><td><button className="text-button" onClick={() => { setSelectedDate(day.date); setSessionOffset(0) }}>{fmtDate(`${day.date}T12:00:00+05:00`, locale)}</button></td><td>{fmtDuration(day.duration_seconds, language)}</td><td>{day.session_count}</td></tr>)}
        {!days.length && <tr><td className="empty" colSpan={3}>{t('noAttendanceRecords')}</td></tr>}
      </tbody></table></div>
      <Pager offset={dayOffset} limit={25} total={dailyTotal} onPage={setDayOffset} />
    </section>
    {selectedDate && <section className="panel"><div className="panel-heading"><div><p className="eyebrow">{t('attendanceOnDate')}</p><h2>{fmtDate(`${selectedDate}T12:00:00+05:00`, locale)}</h2></div></div><SessionTable sessions={sessions} /><Pager offset={sessionOffset} limit={25} total={sessionTotal} onPage={setSessionOffset} /></section>}
  </>
}

function Attendance() {
  const { t } = useLanguage()
  const [items,setItems]=useState<Session[]>([]);const [date,setDate]=useState('');const [student,setStudent]=useState('');const [group,setGroup]=useState('');const [students,setStudents]=useState<Array<{id:string;full_name:string;username:string}>>([]);const [offset,setOffset]=useState(0);const [total,setTotal]=useState(0);const [error,setError]=useState('')
  const filters=`limit=25&offset=${offset}${date?`&date=${date}`:''}${student?`&student_id=${student}`:''}${group?`&group=${encodeURIComponent(group)}`:''}`
  const load=()=>request<{items:Session[];total:number}>(`/admin/attendance?${filters}`).then(r=>{setItems(r.items);setTotal(r.total)}).catch(e=>setError(e.message))
  useEffect(()=>{void load()},[date,student,group,offset])
  useEffect(()=>{void request<{items:typeof students}>('/admin/students?limit=100').then(r=>setStudents(r.items)).catch(e=>setError(e.message))},[])
  async function correct(session:Session){const reason=window.prompt(t('requiredCorrectionReason'));if(!reason?.trim())return;const checkIn=window.prompt(t('checkInTimePrompt'));const checkOut=window.prompt(t('checkOutTimePrompt'));const body:{reason:string;check_in_at?:string;check_out_at?:string|null}={reason};if(checkIn)body.check_in_at=checkIn;if(checkOut==='null')body.check_out_at=null;else if(checkOut)body.check_out_at=checkOut;try{await request(`/admin/attendance/${session.id}`,{method:'PATCH',body:JSON.stringify(body)});await load()}catch(e){setError(e instanceof Error?e.message:t('correctionFailed'))}}
  async function exportCSV(){const params=new URLSearchParams();if(date)params.set('date',date);if(student)params.set('student_id',student);if(group)params.set('group',group);try{await downloadCSV(`/admin/reports/export?${params}`,'attendance.csv')}catch(e){setError(e instanceof Error?e.message:t('unableExportAttendance'))}}
  return <><PageTitle eyebrow={t('administration')} title={t('attendance')} action={<button className="button secondary" onClick={()=>void exportCSV()}>{t('exportCSV')}</button>} /><Alert message={error}/><section className="panel"><div className="panel-heading"><div><p className="eyebrow">{t('sessionLog')}</p><h2>{t('attendanceRecords')}</h2></div><div className="filters"><label className="date-filter">{t('date')}<input type="date" value={date} onChange={e=>{setDate(e.target.value);setOffset(0)}} /></label><label className="date-filter">{t('studentColumn')}<select value={student} onChange={e=>{setStudent(e.target.value);setOffset(0)}}><option value="">{t('allStudents')}</option>{students.map(s=><option key={s.id} value={s.id}>{s.full_name} ({s.username})</option>)}</select></label><label className="date-filter">{t('group')}<input value={group} onChange={e=>{setGroup(e.target.value);setOffset(0)}} placeholder={t('anyGroup')} /></label></div></div><SessionTable sessions={items} student={false} onCorrect={correct}/><Pager offset={offset} limit={25} total={total} onPage={setOffset}/><p className="table-note">{t('timesShownInAlmaty')} {t('correctionsAudited')}</p></section></>
}

function Audit() {
  const { t, locale } = useLanguage()
  const [items, setItems] = useState<Array<{ id: string; action: string; admin_user_id: string; target_user_id: string | null; old_values: unknown; new_values: unknown; created_at: string }>>([])
  const [offset, setOffset] = useState(0)
  const [total, setTotal] = useState(0)
  const [error, setError] = useState('')
  useEffect(() => {
    void request<{ items: typeof items; total: number }>(`/admin/audit-logs?limit=25&offset=${offset}`).then((r) => { setItems(r.items); setTotal(r.total) }).catch((e) => setError(e.message))
  }, [offset])
  async function exportCSV(){try{await downloadCSV('/admin/audit-logs/export','audit-logs.csv')}catch(e){setError(e instanceof Error?e.message:t('unableExportAudit'))}}
  return <><PageTitle eyebrow={t('administration')} title={t('auditTrail')} action={<button className="button secondary" onClick={()=>void exportCSV()}>{t('exportCSV')}</button>}/><Alert message={error}/><section className="panel"><div className="panel-heading"><div><p className="eyebrow">{t('administrativeHistory')}</p><h2>{t('attendanceCorrections')}</h2></div></div><div className="table-scroll"><table><thead><tr><th>{t('time')}</th><th>{t('action')}</th><th>{t('administratorColumn')}</th><th>{t('target')}</th><th>{t('changesReason')}</th></tr></thead><tbody>{items.map(log=><tr key={log.id}><td>{fmtDate(log.created_at,locale)} {fmtTime(log.created_at,locale)}</td><td>{log.action}</td><td>{log.admin_user_id.slice(0,8)}</td><td>{log.target_user_id?.slice(0,8)??'—'}</td><td><code>{t('oldValues')}: {JSON.stringify(log.old_values)} → {t('newValues')}: {JSON.stringify(log.new_values)}</code></td></tr>)}{!items.length&&<tr><td className="empty" colSpan={5}>{t('noAuditEntries')}</td></tr>}</tbody></table></div><Pager offset={offset} limit={25} total={total} onPage={setOffset}/></section></>
}

export default App
