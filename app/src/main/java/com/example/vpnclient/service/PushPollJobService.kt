package com.example.vpnclient.service

import android.app.job.JobParameters
import android.app.job.JobService
import com.example.vpnclient.core.PushNotificationManager
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class PushPollJobService : JobService() {
  private val workerThread = AtomicReference<Thread?>(null)

  override fun onStartJob(params: JobParameters?): Boolean {
    val t = thread(start = true, isDaemon = true, name = "KpcPushPollWorker") {
      try {
        PushNotificationManager.checkAndDeliver(applicationContext, forceShowLatest = false)
      } catch (_: Throwable) {
      } finally {
        workerThread.compareAndSet(Thread.currentThread(), null)
        jobFinished(params, false)
      }
    }
    workerThread.set(t)
    return true
  }

  override fun onStopJob(params: JobParameters?): Boolean {
    workerThread.getAndSet(null)?.interrupt()
    return true
  }
}